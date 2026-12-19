import fs from "node:fs";
import path from "node:path";

/** Ensure only the dedicated E2E data directory exists.
 *  Database cleanup is performed by e2e/run_backend.py before uvicorn starts,
 *  because Playwright launches webServer processes before globalSetup. */
export default function globalSetup(): void {
  fs.mkdirSync(path.resolve(process.cwd(), "e2e-data"), { recursive: true });
}
