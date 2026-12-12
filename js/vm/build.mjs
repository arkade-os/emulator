import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { cpSync, mkdirSync, rmSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.dirname(fileURLToPath(import.meta.url));
const repo = path.join(root, "..", "..");
const dist = path.join(root, "dist");
rmSync(dist, { recursive: true, force: true });
mkdirSync(dist);

const version = execFileSync("git", ["describe", "--tags", "--always", "--dirty"], {
    cwd: repo,
    encoding: "utf8",
}).trim();
execFileSync(
    "go",
    [
        "build",
        "-trimpath",
        `-ldflags=-s -w -X main.Version=${version}`,
        "-o",
        path.join(dist, "vm.wasm"),
        "./cmd/vm-wasm",
    ],
    { cwd: repo, stdio: "inherit", env: { ...process.env, GOOS: "js", GOARCH: "wasm" } },
);
const goroot = execFileSync("go", ["env", "GOROOT"], { cwd: repo, encoding: "utf8" }).trim();
cpSync(path.join(goroot, "lib", "wasm", "wasm_exec.js"), path.join(dist, "wasm_exec.js"));
const tsc = createRequire(import.meta.url).resolve("typescript/bin/tsc");
execFileSync(process.execPath, [tsc, "-p", "tsconfig.json"], { cwd: root, stdio: "inherit" });
