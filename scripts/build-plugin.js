// Assembles the Claude plugin (directory listing "panos-mcp") into
// build/plugin/ from the sources in plugin/ plus the server as readable source.
//
// The directory's validator only accepts files it can read in full (text, at
// most 256 KB each, at most 512 files), so the server is NOT shipped as one
// 3 MB bundle. Instead:
//   - server/index.mjs        our own code (dist/), bundled but not minified,
//                             with every npm package left as an import;
//   - server/node_modules/... the npm files that code actually reaches, copied
//                             unchanged with each package's package.json and
//                             license, so Node resolves them as usual.
// Which dependency files are reachable comes from an esbuild metafile of the
// full graph, resolved with Node's own conditions so the copies match what
// Node loads at runtime. checkPlugin() enforces the validator's limits.
//
// The result is what users install, so it's built from an explicit file list
// (no stray .DS_Store, no root package.json/lockfile). The version is stamped
// from package.json at build time, so plugin/.claude-plugin/plugin.json never
// needs bumping by hand.
//
// Expects dist/ to be built (npm run build). Publish with scripts/publish-plugin.js.
import { build } from "esbuild";
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "fs";
import { basename, extname, join, relative } from "path";

const PLUGIN_DIR = "build/plugin";
const SERVER_DIR = `${PLUGIN_DIR}/server`;

// Limits from the directory's automatic checks.
const MAX_FILE_BYTES = 256 * 1024;
const MAX_FILES = 512;
const ALLOWED_EXT = new Set([".md", ".txt", ".json", ".yaml", ".yml", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".js", ".cjs", ".mjs"]);
const LICENSE_RE = /^(licen[cs]e|copying|notice)([.-][\w.-]+)?$/i;

// Native, so it can't ship; src/config/keychain.ts imports it lazily and falls
// back to firewalls.json when it's missing.
const EXTERNAL = ["@napi-rs/keyring"];

const FILES = [
  // The directory reads the listing icon from here only on the first save.
  ["plugin/.claude-plugin/icon.png", ".claude-plugin/icon.png"],
  ["plugin/.mcp.json", ".mcp.json"],
  ["plugin/README.md", "README.md"],
  ["plugin/skills", "skills"],
  ["LICENSE", "LICENSE"],
];

const nodeEnv = {
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node22",
  // Node's conditions only: esbuild's default extra "module" condition could
  // pick files Node never loads.
  conditions: [],
  mainFields: ["main"],
  logLevel: "warning",
};

rmSync(PLUGIN_DIR, { recursive: true, force: true });
mkdirSync(`${PLUGIN_DIR}/.claude-plugin`, { recursive: true });

const { version } = JSON.parse(readFileSync("package.json", "utf8"));
const manifest = JSON.parse(readFileSync("plugin/.claude-plugin/plugin.json", "utf8"));
// Put version right after name so the manifest reads naturally.
const { name, ...rest } = manifest;
writeFileSync(
  `${PLUGIN_DIR}/.claude-plugin/plugin.json`,
  JSON.stringify({ name, version, ...rest }, null, 2) + "\n"
);

for (const [from, to] of FILES) {
  cpSync(from, `${PLUGIN_DIR}/${to}`, {
    recursive: true,
    filter: (src) => !/(^|\/)(\.DS_Store|Thumbs\.db|desktop\.ini)$/.test(src),
  });
}

// 1. Our own code: one readable ES module, packages left as imports.
await build({
  ...nodeEnv,
  entryPoints: ["dist/index.js"],
  outfile: `${SERVER_DIR}/index.mjs`,
  packages: "external",
});

// 2. The dependency files that code reaches at runtime.
const { metafile } = await build({
  ...nodeEnv,
  entryPoints: ["dist/index.js"],
  outfile: "unused.mjs",
  write: false,
  metafile: true,
  external: EXTERNAL,
});

const packageDirs = new Set();
for (const input of Object.keys(metafile.inputs)) {
  const match = input.match(/^(.*node_modules\/(?:@[^/]+\/)?[^/]+)\//);
  if (!match) continue; // our own dist/ file, already in index.mjs
  if (!input.startsWith("node_modules/")) throw new Error(`Unexpected input outside node_modules: ${input}`);
  cpSync(input, join(SERVER_DIR, input));
  packageDirs.add(match[1]);
}
// Each copied package keeps its license: a license file, or at least the
// "license" field of its package.json when the package ships no file.
const unlicensed = [];
for (const dir of packageDirs) {
  const licenses = readdirSync(dir).filter((file) => LICENSE_RE.test(file));
  for (const file of ["package.json", ...licenses]) cpSync(join(dir, file), join(SERVER_DIR, dir, file));
  if (!licenses.length && !JSON.parse(readFileSync(join(dir, "package.json"), "utf8")).license) unlicensed.push(dir);
}
if (unlicensed.length) {
  console.error(`No license file or "license" field in: ${unlicensed.join(", ")}`);
  process.exit(1);
}

checkPlugin(PLUGIN_DIR);
console.log(`Plugin ${name} v${version} assembled in ${PLUGIN_DIR}/ (${packageDirs.size} npm packages).`);

function listFiles(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    return entry.isDirectory() ? listFiles(path) : [path];
  });
}

function checkPlugin(root) {
  const files = listFiles(root);
  const problems = [];
  if (files.length > MAX_FILES) problems.push(`${files.length} files, the directory accepts at most ${MAX_FILES}`);
  for (const file of files) {
    const rel = relative(root, file);
    const base = basename(rel);
    if (!ALLOWED_EXT.has(extname(base).toLowerCase()) && !LICENSE_RE.test(base)) problems.push(`${rel}: file type not accepted`);
    if (base.endsWith(".d.ts") || base.endsWith(".map")) problems.push(`${rel}: not needed at runtime`);
    const { size } = statSync(file);
    if (size > MAX_FILE_BYTES) problems.push(`${rel}: ${Math.round(size / 1024)} KB, over the 256 KB limit`);
  }
  if (existsSync(join(root, "package.json"))) problems.push("package.json at the plugin root");
  if (problems.length) {
    console.error(`Plugin fails the directory's file checks:\n  ${problems.join("\n  ")}`);
    process.exit(1);
  }
  console.log(`Plugin files: ${files.length}/${MAX_FILES}, largest ${Math.round(Math.max(...files.map((f) => statSync(f).size)) / 1024)} KB.`);
}
