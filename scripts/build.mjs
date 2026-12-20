import { execFileSync } from "node:child_process";
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const distDir = resolve(rootDir, "dist");
const tscBin = require.resolve("typescript/bin/tsc");

rmSync(distDir, { recursive: true, force: true });

execFileSync(process.execPath, [tscBin, "-p", resolve(rootDir, "tsconfig.esm.json")], {
  cwd: rootDir,
  stdio: "inherit",
});

execFileSync(process.execPath, [tscBin, "-p", resolve(rootDir, "tsconfig.cjs.json")], {
  cwd: rootDir,
  stdio: "inherit",
});

mkdirSync(resolve(distDir, "esm"), { recursive: true });
mkdirSync(resolve(distDir, "cjs"), { recursive: true });

writeFileSync(resolve(distDir, "esm", "package.json"), '{\n  "type": "module"\n}\n', "utf8");
writeFileSync(resolve(distDir, "cjs", "package.json"), '{\n  "type": "commonjs"\n}\n', "utf8");

// Emit explicit .cjs / .d.cts CommonJS entry shims matching package.json exports
writeFileSync(
  resolve(distDir, "cjs", "index.cjs"),
  '"use strict";\nmodule.exports = require("./index.js");\n',
  "utf8",
);
writeFileSync(
  resolve(distDir, "cjs", "index.d.cts"),
  'export * from "./index.js";\n',
  "utf8",
);

function walkFiles(dir) {
  const found = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      found.push(...walkFiles(full));
    } else {
      found.push(full);
    }
  }
  return found;
}

const allDistFiles = walkFiles(distDir);
const mapFiles = allDistFiles.filter((file) => file.endsWith(".map"));
if (mapFiles.length > 0) {
  throw new Error(`Unexpected source or declaration map files in dist/: ${mapFiles.join(", ")}`);
}

// Verify ZERO runtime or type imports of `grammy` or `@grammyjs/*` in ALL emitted artifacts
// so `grammy-paymos` remains 100% zero-runtime-dependency with structural grammY v1 compatibility.
const GRAMMY_IMPORT_RE =
  /\b(?:require\s*\(|from\s+|import\s*\(?)\s*["'](?:grammy|@grammyjs\/[^"']+)(?:\/|["'])/;
for (const file of allDistFiles.filter(
  (f) => f.endsWith(".js") || f.endsWith(".cjs") || f.endsWith(".d.ts") || f.endsWith(".d.cts"),
)) {
  const src = readFileSync(file, "utf8");
  if (GRAMMY_IMPORT_RE.test(src)) {
    throw new Error(`Unexpected grammy import in emitted artifact: ${file}`);
  }
}
