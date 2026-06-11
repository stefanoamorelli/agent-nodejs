import { z } from 'zod';

// Boundary validation for the credential deposit body — a frontend HTTP body, so .strict()
// rejects unknown keys outright (including any attempt to smuggle a user id; the JWT is the only
// identity source). Length bounds mirror the column limits so oversized input fails here with a
// 400 instead of a dialect-dependent insert error. The refresh token and client secret are
// unbounded: they land in BLOB columns and the body parser already caps the payload size.
export const depositCredentialsBodySchema = z
  .object({
    mcpServerId: z.string().min(1).max(255),
    refreshToken: z.string().min(1),
    clientId: z.string().max(255).optional(),
    clientSecret: z.string().optional(),
    clientSecretExpiresAt: z
      .string()
      .refine(value => !Number.isNaN(Date.parse(value)), { message: 'must be a parseable date' })
      .optional(),
    tokenEndpoint: z.string().max(2048).optional(),
    tokenEndpointAuthMethod: z.string().max(64).optional(),
    scopes: z.string().max(2048).optional(),
  })
  .strict();

export type DepositCredentialsBody = z.infer<typeof depositCredentialsBodySchema>;
