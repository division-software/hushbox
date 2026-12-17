import type { Destination } from "../config.js";

export interface StoreRequest {
  /** Env-var style name, e.g. STRIPE_API_KEY */
  name: string;
  value: string;
  description?: string;
  /** Optional per-request .env file (dotenv only, needs allowPathOverride). */
  envFile?: string;
}

export interface StoreResult {
  /** Where it went, safe to show to the model, e.g. "op://Dev/STRIPE_API_KEY/credential". */
  reference: string;
  /** Short human note, e.g. "updated existing item". */
  note?: string;
}

export interface CheckResult {
  ok: boolean;
  message: string;
}

export interface Backend<D extends Destination = Destination> {
  type: D["type"];
  store(dest: D, req: StoreRequest): Promise<StoreResult>;
  /** Cheap readiness check used by `hushbox doctor` and the setup wizard. */
  check(dest: D): Promise<CheckResult>;
  /**
   * Read a value back, for `show_secret` (reveal to the user, never the model).
   * Optional: a backend without it can't be revealed.
   */
  read?(dest: D, name: string, opts?: { envFile?: string }): Promise<string>;
}
