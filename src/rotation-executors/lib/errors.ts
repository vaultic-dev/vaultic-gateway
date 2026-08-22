/** Subset of packages/server/src/lib/errors.ts's HttpError helpers — only the ones rotation
 *  executors actually throw. Kept here as the canonical copy (server's errors.ts re-exports these
 *  rather than duplicating them) so this package stays free of server-domain concerns like
 *  billing/plan-limit/policy errors while still sharing one HttpError shape with the server. */
export class HttpError extends Error {
  statusCode: number;
  /** Extra fields spread into the JSON error response alongside `error` — e.g. a slug-conflict
   *  suggestion. Omitted entirely (no `details` key) when there's nothing beyond the message. */
  details?: Record<string, unknown>;
  constructor(statusCode: number, message: string, details?: Record<string, unknown>) {
    super(message);
    this.statusCode = statusCode;
    this.details = details;
  }
}

export const BadRequest = (message: string) => new HttpError(400, message);
