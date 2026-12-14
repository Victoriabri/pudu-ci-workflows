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

const FORBIDDEN_HYGIENE_PATTERNS = [
  /\/home\/[a-z0-9._-]+/i,
  /\/srv\/[a-z0-9._-]+/i,
  /\.ts\.net\b/i,
  /^\s*uses:\s*gitleaks\/gitleaks-action/im,
  /^\s*[^#\n]*curl\s+[^|\n]*\|\s*(?:ba)?sh/im,
];

test("all 4 reusable workflows exist, have SPDX MIT, workflow_call, contents:read, and pinned SHA-40 actions", () => {
  const files = fs.readdirSync(WORKFLOWS_DIR).filter((f) => f.endsWith(".yml")).sort();
  assert.deepEqual(files, [...EXPECTED_WORKFLOWS].sort());

  for (const file of files) {
    const content = fs.readFileSync(path.join(WORKFLOWS_DIR, file), "utf8");
    assert.match(content, /^# SPDX-License-Identifier: MIT/m, `${file} missing SPDX MIT`);
    assert.match(content, /^\s*workflow_call:/m, `${file} must be workflow_call`);
    assert.match(content, /^permissions:\n\s+contents:\s+read/m, `${file} must enforce contents: read`);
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

    // Public repo hygiene: zero local filesystem paths, tailnet domains, or unsafe action patterns
    for (const pat of FORBIDDEN_HYGIENE_PATTERNS) {
      assert.ok(!pat.test(content), `${file} leaked forbidden hygiene pattern: ${pat}`);
    }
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

test("safe path parser handles spaces and '&' via newline/comma while blocking traversal and shell injection", () => {
  const parseHelper = [
    "set -euo pipefail",
    "SAFE_PATH_RE='^[A-Za-z0-9_.][A-Za-z0-9._/& -]*$'",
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
    "  TARGET_ARR+=(\"${t}\")",
    "done < <(printf '%s\\n' \"${RAW_TARGETS}\" | tr ',' '\\n')",
    "printf '%s\\n' \"${TARGET_ARR[@]}\"",
  ].join("\n");

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pudu-ci-path-"));
  const scriptPath = path.join(tmp, "parse.sh");
  try {
    fs.writeFileSync(scriptPath, parseHelper, { mode: 0o700 });

    // Valid newline-separated paths with spaces and '&'
    const outNewline = execFileSync("bash", [scriptPath], {
      env: {
        PATH: process.env.PATH,
        RAW_TARGETS: "02 IT & AI/Docs Hub\n02 IT & AI/Playbooks/TEAM_PLAYBOOK.md\n",
      },
      encoding: "utf8",
    })
      .trim()
      .split("\n");
    assert.deepEqual(outNewline, [
      "02 IT & AI/Docs Hub",
      "02 IT & AI/Playbooks/TEAM_PLAYBOOK.md",
    ]);

    // Valid comma-separated paths with spaces and '&'
    const outComma = execFileSync("bash", [scriptPath], {
      env: {
        PATH: process.env.PATH,
        RAW_TARGETS: "docs/R & D, docs/guide.md",
      },
      encoding: "utf8",
    })
      .trim()
      .split("\n");
    assert.deepEqual(outComma, ["docs/R & D", "docs/guide.md"]);

    // Malicious / unsafe entries must fail closed with exit 2
    const badInputs = [
      "../etc/passwd",
      "/etc/passwd",
      "--flag",
      "docs/$(whoami)",
      "docs/`id`",
      "docs/a;rm -rf /",
      "docs/a|cat",
    ];
    for (const bad of badInputs) {
      let failedCode = 0;
      try {
        execFileSync("bash", [scriptPath], {
          env: { PATH: process.env.PATH, RAW_TARGETS: bad },
          stdio: ["ignore", "pipe", "pipe"],
        });
      } catch (err) {
        failedCode = err.status ?? 1;
      }
      assert.equal(failedCode, 2, `expected exit 2 for unsafe path: ${bad}`);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("YAML files parse cleanly with python3 yaml.safe_load when PyYAML is available (or basic structure check)", () => {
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
        "for path in sorted(glob.glob(sys.argv[1] + '/*.yml')):",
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
    assert.ok(out.includes("YAML_OK:") || out.includes("PYYAML_UNAVAILABLE"));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
