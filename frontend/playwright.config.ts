import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig, devices } from "@playwright/test";

const configDir = path.dirname(fileURLToPath(import.meta.url));

function detectPython(): string {
  if (process.env.SENTINELX_PYTHON) return process.env.SENTINELX_PYTHON;
  const relative = process.platform === "win32"
    ? ["..", ".venv", "Scripts", "python.exe"]
    : ["..", ".venv", "bin", "python"];
  const localVenv = path.resolve(configDir, ...relative);
  return fs.existsSync(localVenv) ? localVenv : "python";
}

function detectBrowser(): string | undefined {
  if (process.env.SENTINELX_BROWSER_PATH) return process.env.SENTINELX_BROWSER_PATH;
  const roots = process.platform === "win32"
    ? [path.join(os.homedir(), "AppData", "Local", "ms-playwright")]
    : [path.join(os.homedir(), ".cache", "ms-playwright")];

  for (const root of roots) {
    if (!fs.existsSync(root)) continue;
    const dirs = fs.readdirSync(root)
      .filter((name) => /^chromium(?:_headless_shell)?-\d+$/.test(name))
      .sort((a, b) => {
        const aShell = a.startsWith("chromium_headless_shell") ? 1 : 0;
        const bShell = b.startsWith("chromium_headless_shell") ? 1 : 0;
        if (aShell !== bShell) return bShell - aShell;
        return Number(b.split("-").pop()) - Number(a.split("-").pop());
      });

    for (const dir of dirs) {
      const exe = dir.startsWith("chromium_headless_shell")
        ? path.join(root, dir, "chrome-headless-shell-win64", "chrome-headless-shell.exe")
        : path.join(root, dir, "chrome-win64", "chrome.exe");
      if (!fs.existsSync(exe)) continue;
      // Locked-down machines can block a freshly downloaded browser binary.
      const probe = spawnSync(exe, ["--version"], { stdio: "ignore" });
      if (!probe.error && probe.status === 0) return exe;
    }
  }
  return undefined;
}

const python = detectPython();
const browserPath = detectBrowser();
const dbPath = path.resolve(configDir, "e2e-data", `sentinelx-e2e-${Date.now()}.db`);

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 120_000,
  expect: { timeout: 15_000 },
  reporter: [["list"], ["html", { outputFolder: "playwright-report", open: "never" }]],
  globalSetup: "./e2e/global-setup.ts",
  use: {
    baseURL: "http://127.0.0.1:5173",
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    ...devices["Desktop Chrome"],
    ...(browserPath ? { launchOptions: { executablePath: browserPath } } : {}),
  },
  webServer: [
    {
      command: `${python} ${path.resolve(configDir, "e2e", "run_backend.py")}`,
      cwd: "../backend",
      env: {
        SENTINELX_DB_PATH: dbPath,
        SENTINELX_VAULT: "local",
        SENTINELX_GRAPH_ALLOW_SAMPLE_FALLBACK: "0",
      },
      url: "http://127.0.0.1:18000/health",
      reuseExistingServer: false,
      timeout: 120_000,
    },
    {
      command: "npm run dev -- --host 127.0.0.1 --port 5173 --strictPort",
      cwd: ".",
      env: { VITE_API_BASE: "http://127.0.0.1:18000" },
      url: "http://127.0.0.1:5173",
      reuseExistingServer: false,
      timeout: 120_000,
    },
  ],
});
