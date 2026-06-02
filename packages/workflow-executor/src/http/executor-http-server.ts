import type CredentialEncryption from '../crypto/credential-encryption';
import type { Logger } from '../ports/logger-port';
import type { WorkflowPort } from '../ports/workflow-port';
import type Runner from '../runner';
import type McpOAuthCredentialsStore from '../stores/mcp-oauth-credentials-store';
import type { StepUser } from '../types/execution-context';
import type { Server } from 'http';

import bodyParser from '@koa/bodyparser';
import Router from '@koa/router';
import http from 'http';
import Koa from 'koa';
import koaJwt from 'koa-jwt';

import serializeStepForWire from './step-serializer';
import ConsoleLogger from '../adapters/console-logger';
import {
  ExecutorEncryptionKeyMissingError,
  RunAlreadyInFlightError,
  RunNotFoundError,
  UserMismatchError,
  WorkflowExecutorError,
  extractErrorMessage,
} from '../errors';

export interface ExecutorHttpServerOptions {
  port: number;
  runner: Runner;
  authSecret: string;
  workflowPort: WorkflowPort;
  logger?: Logger;
  mcpOAuthCredentialsStore?: McpOAuthCredentialsStore;
  credentialEncryption?: CredentialEncryption;
}

interface DepositCredentialsBody {
  mcpServerId?: string;
  refreshToken?: string;
  clientId?: string;
  clientSecret?: string;
  clientSecretExpiresAt?: string;
  tokenEndpoint?: string;
  tokenEndpointAuthMethod?: string;
  scopes?: string;
}

export default class ExecutorHttpServer {
  private readonly app: Koa;
  private readonly options: ExecutorHttpServerOptions;
  private readonly logger: Logger;
  private readonly mcpOAuthCredentialsStore?: McpOAuthCredentialsStore;
  private server: Server | null = null;

  constructor(options: ExecutorHttpServerOptions) {
    this.options = options;
    this.logger = options.logger ?? new ConsoleLogger();
    this.mcpOAuthCredentialsStore = options.mcpOAuthCredentialsStore;
    this.app = new Koa();

    // Error middleware — catches all errors (including JWT 401) and returns structured JSON
    this.app.use(async (ctx, next) => {
      try {
        await next();
      } catch (err: unknown) {
        const { status } = err as { status?: number };

        if (status === 401) {
          ctx.status = 401;
          ctx.body = { error: 'Unauthorized' };

          return;
        }

        this.logger.error('Unhandled HTTP error', {
          method: ctx.method,
          path: ctx.path,
          error: extractErrorMessage(err),
          stack: err instanceof Error ? err.stack : undefined,
        });
        ctx.status = 500;
        ctx.body = { error: 'Internal server error' };
      }
    });

    // Health endpoint — before JWT so it's publicly accessible (infra probes don't send tokens)
    this.app.use(async (ctx, next) => {
      if (ctx.method === 'GET' && ctx.path === '/health') {
        const { state } = this.options.runner;
        ctx.status = state === 'running' || state === 'draining' ? 200 : 503;
        ctx.body = { state };

        return;
      }

      await next();
    });

    this.app.use(bodyParser());

    // JWT middleware — validates Bearer token using authSecret
    // tokenKey: 'rawToken' exposes the raw token string on ctx.state.rawToken for downstream use
    this.app.use(
      koaJwt({ secret: options.authSecret, cookie: 'forest_session_token', tokenKey: 'rawToken' }),
    );

    const router = new Router();

    // hasRunAccess authorization — only on GET (read-only route).
    // Trigger handles its own authz by comparing bearer user with step.user.
    router.get(
      '/runs/:runId',
      this.hasRunAccessMiddleware.bind(this),
      this.handleGetRun.bind(this),
    );
    router.post('/runs/:runId/trigger', this.handleTrigger.bind(this));

    // Registered only when both dependencies are wired (a real executor with a database) — keeps
    // the OAuth deposit surface absent (and dormant) on in-memory / OAuth-less deployments.
    const credentialsStore = this.options.mcpOAuthCredentialsStore;
    const { credentialEncryption } = this.options;

    if (credentialsStore && credentialEncryption) {
      router.post('/mcp-oauth-credentials', ctx =>
        this.handleDepositCredentials(ctx, credentialsStore, credentialEncryption),
      );
      router.delete('/mcp-oauth-credentials/:mcpServerId', ctx =>
        this.handleDeleteCredentials(ctx, credentialsStore),
      );
    }

    this.app.use(router.routes());
    this.app.use(router.allowedMethods());
  }

  async start(): Promise<void> {
    if (this.mcpOAuthCredentialsStore) {
      await this.mcpOAuthCredentialsStore.init(this.logger);
    }

    return new Promise((resolve, reject) => {
      this.server = http.createServer(this.app.callback());
      this.server.once('error', reject);
      this.server.listen(this.options.port, resolve);
    });
  }

  async stop(): Promise<void> {
    return new Promise((resolve, reject) => {
      if (!this.server) {
        resolve();

        return;
      }

      this.server.close(err => {
        if (err) {
          reject(err);
        } else {
          this.server = null;
          resolve();
        }
      });
    });
  }

  get callback() {
    return this.app.callback();
  }

  private async hasRunAccessMiddleware(ctx: Koa.Context, next: Koa.Next): Promise<void> {
    const user = ctx.state.user as StepUser;

    try {
      const allowed = await this.options.workflowPort.hasRunAccess(ctx.params.runId, user);

      if (!allowed) {
        ctx.status = 403;
        ctx.body = { error: 'Forbidden' };

        return;
      }
    } catch (err) {
      this.logger.error('Failed to check run access', {
        runId: ctx.params.runId,
        method: ctx.method,
        path: ctx.path,
        error: extractErrorMessage(err),
        stack: err instanceof Error ? err.stack : undefined,
      });
      ctx.status = 503;
      ctx.body = { error: 'Service unavailable' };

      return;
    }

    await next();
  }

  private async handleGetRun(ctx: Koa.Context): Promise<void> {
    const steps = await this.options.runner.getRunStepExecutions(ctx.params.runId);
    ctx.body = { steps: steps.map(serializeStepForWire) };
  }

  private async handleTrigger(ctx: Koa.Context): Promise<void> {
    const { runId } = ctx.params;
    const bearerUserId = this.getBearerUserId(ctx);

    if (bearerUserId === null) {
      ctx.status = 400;
      ctx.body = { error: 'Missing or invalid user id in token' };

      return;
    }

    const pendingData = (ctx.request.body as { pendingData?: unknown })?.pendingData;

    try {
      await this.options.runner.triggerPoll(runId, {
        pendingData,
        bearerUserId,
      });
    } catch (err) {
      if (err instanceof RunNotFoundError) {
        ctx.status = 404;
        ctx.body = { error: 'Run not found or unavailable' };

        return;
      }

      if (err instanceof RunAlreadyInFlightError) {
        ctx.status = 400;
        ctx.body = { error: err.message };

        return;
      }

      if (err instanceof UserMismatchError) {
        this.logger.error('User mismatch on trigger', { runId, bearerUserId });
        ctx.status = 403;
        ctx.body = { error: 'Forbidden' };

        return;
      }

      if (err instanceof WorkflowExecutorError) {
        this.logger.error('Malformed run on trigger', {
          runId,
          bearerUserId,
          error: extractErrorMessage(err),
          stack: err.stack,
        });
        ctx.status = 400;
        ctx.body = { error: err.userMessage };

        return;
      }

      throw err;
    }

    ctx.status = 200;
    ctx.body = { triggered: true };
  }

  private getBearerUserId(ctx: Koa.Context): number | null {
    const rawId = (ctx.state.user as { id?: unknown })?.id;
    const userId = typeof rawId === 'number' ? rawId : Number(rawId);

    return Number.isFinite(userId) ? userId : null;
  }

  private async handleDepositCredentials(
    ctx: Koa.Context,
    store: McpOAuthCredentialsStore,
    encryption: CredentialEncryption,
  ): Promise<void> {
    const userId = this.getBearerUserId(ctx);

    if (userId === null) {
      ctx.status = 400;
      ctx.body = { error: 'Missing or invalid user id in token' };

      return;
    }

    const body = (ctx.request.body ?? {}) as DepositCredentialsBody;

    if (!body.mcpServerId || !body.refreshToken) {
      ctx.status = 400;
      ctx.body = { error: 'mcpServerId and refreshToken are required' };

      return;
    }

    try {
      const refreshToken = encryption.encrypt(body.refreshToken);
      const clientSecret = body.clientSecret ? encryption.encrypt(body.clientSecret) : null;

      await store.upsert({
        userId,
        mcpServerId: body.mcpServerId,
        refreshTokenEnc: refreshToken.ciphertext,
        clientId: body.clientId ?? null,
        clientSecretEnc: clientSecret?.ciphertext ?? null,
        clientSecretExpiresAt: body.clientSecretExpiresAt
          ? new Date(body.clientSecretExpiresAt)
          : null,
        tokenEndpoint: body.tokenEndpoint ?? null,
        tokenEndpointAuthMethod: body.tokenEndpointAuthMethod ?? null,
        scopes: body.scopes ?? null,
        encKeyVersion: refreshToken.encKeyVersion,
      });
    } catch (err) {
      if (err instanceof ExecutorEncryptionKeyMissingError) {
        ctx.status = 503;
        ctx.body = { code: err.code };

        return;
      }

      throw err;
    }

    ctx.status = 200;
    ctx.body = { stored: true };
  }

  private async handleDeleteCredentials(
    ctx: Koa.Context,
    store: McpOAuthCredentialsStore,
  ): Promise<void> {
    const userId = this.getBearerUserId(ctx);

    if (userId === null) {
      ctx.status = 400;
      ctx.body = { error: 'Missing or invalid user id in token' };

      return;
    }

    await store.delete(userId, ctx.params.mcpServerId);
    ctx.status = 204;
  }
}
