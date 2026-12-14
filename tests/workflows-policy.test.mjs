// SPDX-License-Identifier: MIT
// Offline deterministic Gate #3a policy & script-safety tests for pudu-ci-workflows (0 external deps).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const WORKFLOWS_DIR = path.join(REPO_ROOT, ".github", "workflows");

const EXPECTED_WORKFLOWS = [
  "ci-node-fast.yml",
  "ci-node-full.yml",
  "ci-governance-generic.yml",
  "security-weekly.yml",
];

const ALLOWED_ACTION_PINS = new Set([
  "actions/checkout@11d5960a326750d5838078e36cf38b85af677262",
  "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020",
  "actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830",
]);

const GITLEAKS_SHA256 = "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb";
const TRIVY_SHA256 = "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6";

const FORBIDDEN_PRIVATE_LEAK_PATTERNS = [
  /\/home\/[a-z0-9._-]+/i,
  /\/srv\/[a-z0-9._-]+/i,
  /\.ts\.net\b/i,
];

const FORBIDDEN_WORKFLOW_EXEC_PATTERNS = [
  ...FORBIDDEN_PRIVATE_LEAK_PATTERNS,
  /^\s*uses:\s*gitleaks\/gitleaks-action/im,
  /^\s*[^#\n]*curl\s+[^|\n]*\|\s*(?:ba)?sh/im,
];

test("all 4 reusable workflows exist, have SPDX MIT, workflow_call, contents:read, persist-credentials:false, pinned SHA-40, and zero ${{ in run:", () => {
  const files = fs.readdirSync(WORKFLOWS_DIR).filter((f) => f.endsWith(".yml")).sort();
  assert.deepEqual(files, [...EXPECTED_WORKFLOWS].sort());

  for (const file of files) {
    const content = fs.readFileSync(path.join(WORKFLOWS_DIR, file), "utf8");
    assert.match(content, /^# SPDX-License-Identifier: MIT/m, `${file} missing SPDX MIT`);
    assert.match(content, /^\s*workflow_call:/m, `${file} must be workflow_call`);
    assert.match(content, /^permissions:\n\s+contents:\s+read/m, `${file} must enforce contents: read`);
    assert.match(content, /persist-credentials:\s*false/, `${file} must set persist-credentials: false on checkout`);
    assert.ok(!content.includes("\t"), `${file} must not contain raw tab characters in YAML`);

    // Every uses: line must reference a verified 40-char immutable SHA pin
    const usesRe = /^\s*uses:\s*([^\s#]+)/gm;
    let m;
    let usesCount = 0;
    while ((m = usesRe.exec(content)) !== null) {
      usesCount += 1;
      assert.ok(
        ALLOWED_ACTION_PINS.has(m[1]),
        `${file} has unverified or mutable Action reference: ${m[1]}`
      );
    }
    assert.ok(usesCount >= 1, `${file} should have at least one pinned action`);

    // Zero GitHub Actions expression interpolation (${{ ... }}) inside run: blocks
    const lines = content.split(/\r?\n/);
    let inRun = false;
    let runIndent = 0;
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      const mRun = line.match(/^(\s*)run:\s*\|/);
      if (mRun) {
        inRun = true;
        runIndent = mRun[1].length;
        continue;
      }
      if (inRun) {
        if (line.trim() === "") continue;
        const curIndent = line.match(/^(\s*)/)[1].length;
        if (curIndent <= runIndent) {
          inRun = false;
        } else {
          assert.ok(
            !line.includes("${{"),
            `${file}:${i + 1} must not interpolate \${{ }} inside run: block`
          );
        }
      }
    }

    // Public repo hygiene on workflows
    for (const pat of FORBIDDEN_WORKFLOW_EXEC_PATTERNS) {
      assert.ok(!pat.test(content), `${file} leaked forbidden hygiene pattern: ${pat}`);
    }
  }

  // Public repo hygiene on README.md and tests/
  const readme = fs.readFileSync(path.join(REPO_ROOT, "README.md"), "utf8");
  const selfTest = fs.readFileSync(path.join(REPO_ROOT, "tests", "workflows-policy.test.mjs"), "utf8");
  for (const pat of FORBIDDEN_PRIVATE_LEAK_PATTERNS) {
    assert.ok(!pat.test(readme), `README.md leaked forbidden private pattern: ${pat}`);
    assert.ok(!pat.test(selfTest), `tests/workflows-policy.test.mjs leaked forbidden private pattern: ${pat}`);
  }
});

test("Gitleaks and Trivy SHA-256 checksums match verified supply-chain hashes and security-weekly timeout <= 10m", () => {
  const fast = fs.readFileSync(path.join(WORKFLOWS_DIR, "ci-node-fast.yml"), "utf8");
  const full = fs.readFileSync(path.join(WORKFLOWS_DIR, "ci-node-full.yml"), "utf8");
  const gov = fs.readFileSync(path.join(WORKFLOWS_DIR, "ci-governance-generic.yml"), "utf8");
  const sec = fs.readFileSync(path.join(WORKFLOWS_DIR, "security-weekly.yml"), "utf8");

  assert.ok(fast.includes(GITLEAKS_SHA256));
  assert.ok(gov.includes(GITLEAKS_SHA256));
  assert.ok(sec.includes(GITLEAKS_SHA256));
  assert.ok(full.includes(TRIVY_SHA256));
  assert.ok(sec.includes(TRIVY_SHA256));

  const secTimeout = sec.match(/timeout-minutes:\s*(\d+)/);
  assert.ok(secTimeout, "security-weekly.yml must specify timeout-minutes");
  assert.ok(Number(secTimeout[1]) <= 10, `security-weekly timeout must be <= 10m, got ${secTimeout[1]}`);
});

test("safe path parser & confinement helper handle spaces/'&' and block intermediate symlink escapes (S6)", () => {
  const helperScript = [
    "set -euo pipefail",
    "SAFE_PATH_RE='^[A-Za-z0-9_.][A-Za-z0-9._/& -]*$'",
    "WS_REAL=\"$(realpath -e -- \"${TEST_WS}\")\"",
    "assert_confined_path() {",
    "  local target=\"$1\"",
    "  local expected_type=\"$2\"",
    "  local cur=\".\"",
    "  local IFS='/'",
    "  local -a segs=()",
    "  read -r -a segs <<< \"${target}\"",
    "  for seg in \"${segs[@]}\"; do",
    "    [ -z \"${seg}\" ] || [ \"${seg}\" = \".\" ] && continue",
    "    cur=\"${cur}/${seg}\"",
    "    if [ -L \"${cur}\" ]; then",
    "      echo \"SYMLINK:${target}\" >&2",
    "      exit 2",
    "    fi",
    "  done",
    "  local resolved",
    "  resolved=\"$(realpath -e -- \"${target}\" 2>/dev/null)\" || exit 2",
    "  if [[ \"${resolved}\" != \"${WS_REAL}\" && \"${resolved}\" != \"${WS_REAL}/\"* ]]; then",
    "    echo \"ESCAPE:${target}\" >&2",
    "    exit 2",
    "  fi",
    "  if [ \"${expected_type}\" = \"file\" ] && [ ! -f \"${resolved}\" ]; then exit 2; fi",
    "  if [ \"${expected_type}\" = \"dir\" ] && [ ! -d \"${resolved}\" ]; then exit 2; fi",
    "}",
    "cd \"${WS_REAL}\"",
    "TARGET_ARR=()",
    "while IFS= read -r raw_line; do",
    "  raw_line=\"${raw_line%$'\\r'}\"",
    "  t=\"${raw_line#\"${raw_line%%[![:space:]]*}\"}\"",
    "  t=\"${t%\"${t##*[![:space:]]}\"}\"",
    "  [ -z \"${t}\" ] && continue",
    "  if [[ \"${t}\" == /* || \"${t}\" == -* || \"${t}\" == *\"..\"* || ! \"${t}\" =~ ${SAFE_PATH_RE} ]]; then",
    "    echo \"INVALID:${t}\" >&2",
    "    exit 2",
    "  fi",
    "  assert_confined_path \"${t}\" \"any\"",
    "  TARGET_ARR+=(\"${t}\")",
    "done < <(printf '%s\\n' \"${RAW_TARGETS}\" | tr ',' '\\n')",
    "if [ \"${#TARGET_ARR[@]}\" -eq 0 ]; then exit 2; fi",
    "printf '%s\\n' \"${TARGET_ARR[@]}\"",
  ].join("\n");

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pudu-ci-path-"));
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "pudu-ci-out-"));
  const scriptPath = path.join(outside, "parse.sh");
  try {
    fs.writeFileSync(scriptPath, helperScript, { mode: 0o700 });
    fs.mkdirSync(path.join(tmp, "docs", "Architecture & Design"), { recursive: true });
    fs.mkdirSync(path.join(tmp, "docs", "Guides & Playbooks"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "docs", "Guides & Playbooks", "TEAM_PLAYBOOK.md"), "# ok\n");
    fs.writeFileSync(path.join(tmp, "docs", "guide.md"), "# ok\n");

    // Outside file linked through an intermediate directory symlink
    fs.writeFileSync(path.join(outside, "escape.md"), "# outside\n");
    fs.symlinkSync(outside, path.join(tmp, "linked_dir"));

    // Valid newline-separated paths with spaces and '&'
    const outNewline = execFileSync("bash", [scriptPath], {
      env: {
        PATH: process.env.PATH,
        TEST_WS: tmp,
        RAW_TARGETS: "docs/Architecture & Design\ndocs/Guides & Playbooks/TEAM_PLAYBOOK.md\n",
      },
      encoding: "utf8",
    })
      .trim()
      .split("\n");
    assert.deepEqual(outNewline, [
      "docs/Architecture & Design",
      "docs/Guides & Playbooks/TEAM_PLAYBOOK.md",
    ]);

    // Valid comma-separated paths with spaces and '&'
    const outComma = execFileSync("bash", [scriptPath], {
      env: {
        PATH: process.env.PATH,
        TEST_WS: tmp,
        RAW_TARGETS: "docs/Architecture & Design, docs/guide.md",
      },
      encoding: "utf8",
    })
      .trim()
      .split("\n");
    assert.deepEqual(outComma, ["docs/Architecture & Design", "docs/guide.md"]);

    // Malicious, empty, traversal, and intermediate symlink entries must fail closed with exit 2
    const badInputs = [
      " , ",
      "../etc/passwd",
      "/etc/passwd",
      "--flag",
      "docs/$(whoami)",
      "docs/`id`",
      "docs/a;rm -rf /",
      "docs/a|cat",
      "linked_dir/escape.md",
    ];
    for (const bad of badInputs) {
      let failedCode = 0;
      try {
        execFileSync("bash", [scriptPath], {
          env: { PATH: process.env.PATH, TEST_WS: tmp, RAW_TARGETS: bad },
          stdio: ["ignore", "pipe", "pipe"],
        });
      } catch (err) {
        failedCode = err.status ?? 1;
      }
      assert.equal(failedCode, 2, `expected exit 2 for unsafe/empty path: ${bad}`);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test("YAML workflow files parse cleanly with python3 PyYAML (safe_load)", (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pudu-ci-yaml-"));
  const checker = path.join(tmp, "check_yaml.py");
  try {
    fs.writeFileSync(
      checker,
      [
        "import glob, sys",
        "try:",
        "    import yaml",
        "except ImportError:",
        "    print('PYYAML_UNAVAILABLE')",
        "    sys.exit(0)",
        "paths = sorted(glob.glob(sys.argv[1] + '/*.yml'))",
        "assert len(paths) == 4, f'expected 4 workflows, got {len(paths)}'",
        "for path in paths:",
        "    with open(path, 'r', encoding='utf-8') as f:",
        "        doc = yaml.safe_load(f)",
        "    assert isinstance(doc, dict), f'not a mapping: {path}'",
        "    assert 'jobs' in doc and isinstance(doc['jobs'], dict), f'missing jobs: {path}'",
        "    print('YAML_OK:' + path)",
      ].join("\n")
    );
    const out = execFileSync("python3", ["-I", checker, WORKFLOWS_DIR], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    if (out.includes("PYYAML_UNAVAILABLE")) {
      t.skip("PyYAML not installed in host python3");
      return;
    }
    const okCount = out.split(/\r?\n/).filter((l) => l.startsWith("YAML_OK:")).length;
    assert.equal(okCount, 4, `expected 4 YAML_OK lines, got ${okCount}`);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
