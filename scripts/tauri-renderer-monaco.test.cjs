const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const repoRoot = path.join(__dirname, "..");
const pkg = JSON.parse(fs.readFileSync(path.join(repoRoot, "package.json"), "utf8"));
const tauriConf = JSON.parse(
  fs.readFileSync(path.join(repoRoot, "rust", "apps", "netcatty-desktop", "tauri.conf.json"), "utf8"),
);

// Production builds load Monaco from `<base>monaco/vs`, which only exists once
// scripts/copy-monaco.cjs has copied it into public/. Without it every Monaco
// editor (snippet script, SFTP text editor) spins on "loading" forever.
test("the Tauri renderer build copies the Monaco assets", () => {
  const before = tauriConf.build.beforeBuildCommand;
  const command = typeof before === "string" ? before : before.script;
  const match = command.match(/^npm run (\S+)$/);
  assert.ok(match, `unexpected beforeBuildCommand: ${command}`);
  const scriptName = match[1];
  const script = pkg.scripts[scriptName];
  assert.ok(script, `package.json has no "${scriptName}" script`);
  const hook = pkg.scripts[`pre${scriptName}`] ?? "";
  assert.match(`${hook} ${script}`, /copy-monaco\.cjs/);
});
