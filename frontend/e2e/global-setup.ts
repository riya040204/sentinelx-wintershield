import fs from "node:fs";
import path from "node:path";

/** Only the dedicated E2E data directory is used. */
export default function globalSetup(): void {
  fs.mkdirSync(path.resolve(process.cwd(), "e2e-data"), { recursive: true });
}
