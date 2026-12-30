// SPDX-License-Identifier: MIT
// Offline deterministic Gate #3a policy & script-safety tests for pudu-ci-workflows (0 external deps).

import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const WORKFLOWS_DIR = path.join(REPO_ROOT, ".github", "workflows");

const REUSABLE_WORKFLOWS = [
  "ci-node-fast.yml",
  "ci-node-full.yml",
  "ci-governance-generic.yml",
  "security-weekly.yml",
];

const SELF_CI_WORKFLOWS = ["ci.yml"];

const EXPECTED_WORKFLOWS = [...REUSABLE_WORKFLOWS, ...SELF_CI_WORKFLOWS];

const ALLOWED_ACTION_PINS = new Set([
  "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
  "actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce",
  "actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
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

test("all 4 reusable workflows + self-CI exist, have SPDX MIT, valid triggers, contents:read, persist-credentials:false, pinned SHA-40, and zero ${{ in run:", () => {
  const files = fs.readdirSync(WORKFLOWS_DIR).filter((f) => f.endsWith(".yml")).sort();
  assert.deepEqual(files, [...EXPECTED_WORKFLOWS].sort());

  for (const file of files) {
    const content = fs.readFileSync(path.join(WORKFLOWS_DIR, file), "utf8");
    assert.match(content, /^# SPDX-License-Identifier: MIT/m, `${file} missing SPDX MIT`);
    if (REUSABLE_WORKFLOWS.includes(file)) {
      assert.match(content, /^\s*workflow_call:/m, `${file} must be workflow_call`);
    } else {
      assert.match(content, /^\s*pull_request:/m, `${file} must trigger on pull_request`);
      assert.match(content, /^\s*push:/m, `${file} must trigger on push`);
    }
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

    // Zero GitHub Actions expression interpolation (${{ ... }}) inside run: blocks (block scalars and single-line)
    const lines = content.split(/\r?\n/);
    let inRun = false;
    let runIndent = 0;
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (!inRun) {
        const mBlock = line.match(/^(\s*)run:\s*[|>][+-]?\s*(?:#.*)?$/);
        if (mBlock) {
          inRun = true;
          runIndent = mBlock[1].length;
          continue;
        }
        const mInline = line.match(/^\s*run:\s+(.+)$/);
        if (mInline) {
          assert.ok(
            !mInline[1].includes("${{"),
            `${file}:${i + 1} must not interpolate \${{ }} inside single-line run:`
          );
        }
        continue;
      }
      if (line.trim() === "") continue;
      const curIndent = line.match(/^(\s*)/)[1].length;
      if (curIndent <= runIndent) {
        inRun = false;
        const mInline = line.match(/^\s*run:\s+(.+)$/);
        if (mInline) {
          assert.ok(
            !mInline[1].includes("${{"),
            `${file}:${i + 1} must not interpolate \${{ }} inside single-line run:`
          );
        }
      } else {
        assert.ok(
          !line.includes("${{"),
          `${file}:${i + 1} must not interpolate \${{ }} inside run: block`
        );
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

test("real mermaid_lint scripts from workflows handle spaces/'&' and block intermediate symlink escapes (S6)", () => {
  const fastMermaid = extractWorkflowSteps(
    fs.readFileSync(path.join(WORKFLOWS_DIR, "ci-node-fast.yml"), "utf8")
  ).find((s) => s.id === "mermaid_lint");
  const govMermaid = extractWorkflowSteps(
    fs.readFileSync(path.join(WORKFLOWS_DIR, "ci-governance-generic.yml"), "utf8")
  ).find((s) => s.id === "mermaid_lint");
  assert.ok(fastMermaid && fastMermaid.run, "ci-node-fast.yml missing mermaid_lint run block");
  assert.ok(govMermaid && govMermaid.run, "ci-governance-generic.yml missing mermaid_lint run block");

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pudu-ci-path-"));
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "pudu-ci-out-"));
  try {
    fs.mkdirSync(path.join(tmp, "tools"), { recursive: true });
    fs.writeFileSync(
      path.join(tmp, "tools", "echo-args.mjs"),
      "console.log(JSON.stringify(process.argv.slice(2)));\n"
    );
    fs.mkdirSync(path.join(tmp, "docs", "Architecture & Design"), { recursive: true });
    fs.mkdirSync(path.join(tmp, "docs", "Guides & Playbooks"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "docs", "Guides & Playbooks", "TEAM_PLAYBOOK.md"), "# ok\n");
    fs.writeFileSync(path.join(tmp, "docs", "guide.md"), "# ok\n");

    // Outside file linked through an intermediate directory symlink
    fs.writeFileSync(path.join(outside, "escape.md"), "# outside\n");
    fs.writeFileSync(path.join(outside, "evil-linter.mjs"), "console.log('ESCAPE');\n");
    fs.symlinkSync(outside, path.join(tmp, "linked_dir"));

    const realTmp = fs.realpathSync(tmp);
    const cases = [
      {
        label: "ci-node-fast.yml",
        run: fastMermaid.run,
        scriptVar: "MERMAID_LINT_PATH",
        targetsVar: "MERMAID_LINT_TARGETS",
      },
      {
        label: "ci-governance-generic.yml",
        run: govMermaid.run,
        scriptVar: "MERMAID_SCRIPT",
        targetsVar: "MERMAID_TARGETS",
      },
    ];

    for (const c of cases) {
      const execCase = (scriptPath, targets) =>
        runBashScript(c.run, {
          cwd: tmp,
          env: {
            GITHUB_WORKSPACE: tmp,
            [c.scriptVar]: scriptPath,
            [c.targetsVar]: targets,
          },
        });

      const rNewline = execCase(
        "tools/echo-args.mjs",
        "docs/Architecture & Design\ndocs/Guides & Playbooks/TEAM_PLAYBOOK.md\n"
      );
      assert.equal(rNewline.status, 0, `${c.label} newline failed: ${rNewline.stderr}`);
      assert.deepEqual(JSON.parse(rNewline.stdout.trim()), [
        "--root",
        realTmp,
        "--",
        "docs/Architecture & Design",
        "docs/Guides & Playbooks/TEAM_PLAYBOOK.md",
      ]);

      const rComma = execCase("tools/echo-args.mjs", "docs/Architecture & Design, docs/guide.md");
      assert.equal(rComma.status, 0, `${c.label} comma failed: ${rComma.stderr}`);
      assert.deepEqual(JSON.parse(rComma.stdout.trim()), [
        "--root",
        realTmp,
        "--",
        "docs/Architecture & Design",
        "docs/guide.md",
      ]);

      const badTargets = [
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
      for (const bad of badTargets) {
        const rBad = execCase("tools/echo-args.mjs", bad);
        assert.equal(rBad.status, 2, `${c.label} expected exit 2 for unsafe target: ${bad}`);
      }

      const rSymScript = execCase("linked_dir/evil-linter.mjs", "docs/guide.md");
      assert.equal(rSymScript.status, 2, `${c.label} expected exit 2 for symlinked linter script`);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test("YAML workflow files parse cleanly with strict YAML parser (zero silent skip)", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pudu-ci-yaml-"));
  const pyChecker = path.join(tmp, "check_yaml.py");
  const rbChecker = path.join(tmp, "check_yaml.rb");
  try {
    fs.writeFileSync(
      pyChecker,
      [
        "import glob, os, sys",
        "try:",
        "    import yaml",
        "except ImportError:",
        "    print('PYYAML_UNAVAILABLE')",
        "    sys.exit(3)",
        "paths = sorted(glob.glob(sys.argv[1] + '/*.yml'))",
        "assert len(paths) == 5, f'expected 5 workflows, got {len(paths)}'",
        "for p in paths:",
        "    with open(p, 'r', encoding='utf-8') as f:",
        "        doc = yaml.safe_load(f)",
        "    assert isinstance(doc, dict), f'not a mapping: {p}'",
        "    on_val = doc.get('on', doc.get(True))",
        "    if os.path.basename(p) == 'ci.yml':",
        "        assert isinstance(on_val, dict) and 'pull_request' in on_val and 'push' in on_val, f'bad self-ci triggers: {p}'",
        "    else:",
        "        assert isinstance(on_val, dict) and 'workflow_call' in on_val, f'missing workflow_call: {p}'",
        "    assert doc.get('permissions') == {'contents': 'read'}, f'bad permissions: {p}'",
        "    assert 'jobs' in doc and isinstance(doc['jobs'], dict) and len(doc['jobs']) >= 1, f'missing jobs: {p}'",
        "    print('YAML_OK:' + p)",
      ].join("\n")
    );
    fs.writeFileSync(
      rbChecker,
      [
        "require 'yaml'",
        "paths = Dir.glob(File.join(ARGV[0], '*.yml')).sort",
        "raise \"expected 5 workflows, got #{paths.length}\" unless paths.length == 5",
        "paths.each do |p|",
        "  doc = YAML.safe_load(File.read(p), aliases: false)",
        "  raise \"not a mapping: #{p}\" unless doc.is_a?(Hash)",
        "  on_val = doc['on'] || doc[true]",
        "  if File.basename(p) == 'ci.yml'",
        "    raise \"bad self-ci triggers: #{p}\" unless on_val.is_a?(Hash) && on_val.key?('pull_request') && on_val.key?('push')",
        "  else",
        "    raise \"missing workflow_call: #{p}\" unless on_val.is_a?(Hash) && on_val.key?('workflow_call')",
        "  end",
        "  raise \"bad permissions: #{p}\" unless doc['permissions'] == { 'contents' => 'read' }",
        "  raise \"missing jobs: #{p}\" unless doc['jobs'].is_a?(Hash) && !doc['jobs'].empty?",
        "  puts 'YAML_OK:' + p",
        "end",
      ].join("\n")
    );

    let out = "";
    let parsedWith = "";
    try {
      out = execFileSync("python3", ["-I", pyChecker, WORKFLOWS_DIR], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
      });
      parsedWith = "python3-PyYAML";
    } catch (pyErr) {
      if (pyErr.status === 3 || pyErr.code === "ENOENT") {
        try {
          out = execFileSync("ruby", [rbChecker, WORKFLOWS_DIR], {
            encoding: "utf8",
            stdio: ["ignore", "pipe", "pipe"],
          });
          parsedWith = "ruby-YAML";
        } catch (rbErr) {
          assert.fail(
            `Strict YAML validation failed (no python3 PyYAML or ruby YAML available; silent skip forbidden): ${rbErr.message}`
          );
        }
      } else {
        assert.fail(`PyYAML rejected workflow YAML: ${String(pyErr.stderr || pyErr.message)}`);
      }
    }
    const okCount = out.split(/\r?\n/).filter((l) => l.startsWith("YAML_OK:")).length;
    assert.equal(okCount, EXPECTED_WORKFLOWS.length, `expected ${EXPECTED_WORKFLOWS.length} YAML_OK lines via ${parsedWith}, got ${okCount}`);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// Pure-Node (0-deps) extractor for GitHub Actions workflow steps (handles id, if, env, and block run: scripts).
function extractWorkflowSteps(yamlText) {
  const lines = yamlText.split(/\r?\n/);
  const steps = [];
  let inSteps = false;
  let stepsIndent = 0;
  let current = null;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (!inSteps) {
      const mSteps = line.match(/^(\s*)steps:\s*$/);
      if (mSteps) {
        inSteps = true;
        stepsIndent = mSteps[1].length;
      }
      continue;
    }
    if (line.trim() !== "" && !line.trim().startsWith("#")) {
      const ind = line.match(/^(\s*)/)[1].length;
      if (ind <= stepsIndent && !line.trim().startsWith("-")) {
        inSteps = false;
        continue;
      }
    }
    const mStart = line.match(/^(\s*)-\s+name:\s*(.+?)\s*$/);
    if (mStart && mStart[1].length > stepsIndent) {
      current = {
        name: mStart[2],
        id: null,
        ifExpr: null,
        continueOnError: null,
        env: {},
        run: null,
        itemIndent: mStart[1].length,
      };
      steps.push(current);
      continue;
    }
    if (!current) continue;

    const propIndent = current.itemIndent + 2;
    const mId = line.match(/^(\s*)id:\s*([A-Za-z0-9_-]+)\s*$/);
    if (mId && mId[1].length === propIndent) {
      current.id = mId[2];
      continue;
    }
    const mIf = line.match(/^(\s*)if:\s*(.+?)\s*$/);
    if (mIf && mIf[1].length === propIndent) {
      current.ifExpr = mIf[2];
      continue;
    }
    const mCoe = line.match(/^(\s*)continue-on-error:\s*(.+?)\s*$/);
    if (mCoe && mCoe[1].length === propIndent) {
      current.continueOnError = mCoe[2];
      continue;
    }
    const mEnv = line.match(/^(\s*)env:\s*$/);
    if (mEnv && mEnv[1].length === propIndent) {
      let j = i + 1;
      while (j < lines.length) {
        const eline = lines[j];
        if (eline.trim() === "" || eline.trim().startsWith("#")) {
          j += 1;
          continue;
        }
        const eind = eline.match(/^(\s*)/)[1].length;
        if (eind <= propIndent) break;
        const kv = eline.match(/^\s*([A-Za-z0-9_]+):\s*(.+?)\s*$/);
        if (kv) {
          current.env[kv[1]] = kv[2];
        }
        j += 1;
      }
      i = j - 1;
      continue;
    }
    const mRun = line.match(/^(\s*)run:\s*[|>][+-]?\s*$/);
    if (mRun && mRun[1].length === propIndent) {
      const rawBlock = [];
      let j = i + 1;
      while (j < lines.length) {
        const rline = lines[j];
        if (rline.trim() === "") {
          rawBlock.push("");
          j += 1;
          continue;
        }
        const rind = rline.match(/^(\s*)/)[1].length;
        if (rind <= propIndent) break;
        rawBlock.push(rline);
        j += 1;
      }
      while (rawBlock.length > 0 && rawBlock[rawBlock.length - 1] === "") rawBlock.pop();
      const firstNonEmpty = rawBlock.find((l) => l.trim() !== "");
      const blockIndent = firstNonEmpty ? firstNonEmpty.match(/^(\s*)/)[1].length : propIndent + 2;
      current.run = rawBlock.map((l) => (l.length >= blockIndent ? l.slice(blockIndent) : l)).join("\n") + "\n";
      i = j - 1;
      continue;
    }
    const mRunInline = line.match(/^(\s*)run:\s+(.+?)\s*$/);
    if (mRunInline && mRunInline[1].length === propIndent) {
      current.run = `${mRunInline[2]}\n`;
    }
  }
  return steps;
}

function runBashScript(scriptText, { cwd, env }) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pudu-ci-run-"));
  const scriptFile = path.join(tmp, "step.sh");
  try {
    fs.writeFileSync(scriptFile, scriptText, { mode: 0o700 });
    try {
      const stdout = execFileSync("bash", [scriptFile], {
        cwd,
        env: { PATH: process.env.PATH, ...env },
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
      });
      return { status: 0, stdout, stderr: "" };
    } catch (err) {
      return {
        status: err.status ?? 1,
        stdout: String(err.stdout || ""),
        stderr: String(err.stderr || ""),
      };
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function parseGithubOutput(filePath) {
  const out = {};
  if (!fs.existsSync(filePath)) return out;
  for (const line of fs.readFileSync(filePath, "utf8").split(/\r?\n/)) {
    const idx = line.indexOf("=");
    if (idx > 0) {
      out[line.slice(0, idx)] = line.slice(idx + 1);
    }
  }
  return out;
}

test("workflows wire step_summary safely (unique IDs, if: always(), 0 continue-on-error, bash -n on all run steps)", () => {
  const targets = [
    {
      file: "ci-governance-generic.yml",
      expectedIds: [
        "checkout",
        "gitleaks",
        "setup_node",
        "node_tests",
        "eval_harness",
        "registry_check",
        "mermaid_lint",
        "dual_budget",
        "step_summary",
      ],
      expectedStepOutputs: {
        dual_budget: ["files_checked", "max_lines_pct", "max_bytes_pct", "warn_count", "fail_count"],
      },
    },
    {
      file: "ci-node-fast.yml",
      expectedIds: [
        "checkout",
        "gitleaks",
        "setup_node",
        "mermaid_lint",
        "spdx_gate",
        "python_requirements_gate",
        "install_deps",
        "unit_tests_npm",
        "unit_tests_node",
        "step_summary",
      ],
      expectedStepOutputs: {
        python_requirements_gate: ["files_checked", "packages_checked", "hashes_checked", "violations_count"],
      },
    },
    {
      file: "security-weekly.yml",
      expectedIds: [
        "checkout",
        "gitleaks",
        "trivy_scan",
        "setup_node",
        "spdx_gate",
        "python_requirements_gate",
        "npm_audit",
        "step_summary",
      ],
      expectedStepOutputs: {
        python_requirements_gate: ["files_checked", "packages_checked", "hashes_checked", "violations_count"],
      },
    },
  ];

  const forbiddenRawInputsInSummary = [
    "inputs.budget-dir",
    "inputs.node-test-dir",
    "inputs.eval-script-path",
    "inputs.eval-pack-dir",
    "inputs.registry-check-script",
    "inputs.registry-root",
    "inputs.registry-vault",
    "inputs.mermaid-lint-script",
    "inputs.mermaid-lint-path",
    "inputs.mermaid-lint-targets",
    "inputs.unit-test-script",
    "inputs.node-version",
    "inputs.lockfiles",
    "inputs.node-test-files",
    "inputs.sbom-out",
    "inputs.python-requirements",
    "inputs.npm-audit-dirs",
    "inputs.trivy-severity",
    "inputs.gitleaks-sarif-out",
    "inputs.trivy-sarif-out",
  ];

  for (const spec of targets) {
    const content = fs.readFileSync(path.join(WORKFLOWS_DIR, spec.file), "utf8");
    assert.ok(!/^\s*continue-on-error\s*:/m.test(content), `${spec.file} must not mask failures with continue-on-error`);

    const steps = extractWorkflowSteps(content);
    const ids = steps.map((s) => s.id);
    assert.deepEqual(ids, spec.expectedIds, `${spec.file} step IDs mismatch`);
    assert.equal(new Set(ids).size, ids.length, `${spec.file} has duplicate step IDs`);

    const summaryStep = steps.find((s) => s.id === "step_summary");
    assert.ok(summaryStep, `${spec.file} missing step_summary`);
    assert.equal(summaryStep.ifExpr, "always()", `${spec.file} step_summary must use if: always()`);
    assert.ok(summaryStep.run, `${spec.file} step_summary missing run block`);

    const priorIds = new Set(ids.slice(0, ids.indexOf("step_summary")));
    const stepsById = new Map(steps.map((s) => [s.id, s]));

    for (const [envKey, envVal] of Object.entries(summaryStep.env)) {
      for (const rawInput of forbiddenRawInputsInSummary) {
        if (envVal.includes(rawInput)) {
          assert.match(
            envVal,
            /!=\s*''/,
            `${spec.file} step_summary env ${envKey} must only pass boolean check for ${rawInput}, got: ${envVal}`
          );
        }
      }

      const mOutcome = envVal.match(/^\$\{\{\s*steps\.([a-z0-9_-]+)\.outcome\s*\}\}$/);
      if (mOutcome) {
        assert.ok(priorIds.has(mOutcome[1]), `${spec.file} step_summary references unknown step id: ${mOutcome[1]}`);
      }
      const mOut = envVal.match(/^\$\{\{\s*steps\.([a-z0-9_-]+)\.outputs\.([a-z0-9_]+)\s*\}\}$/);
      if (mOut) {
        assert.ok(priorIds.has(mOut[1]), `${spec.file} step_summary outputs ref unknown step id: ${mOut[1]}`);
        const allowedKeys = spec.expectedStepOutputs[mOut[1]] || [];
        assert.ok(allowedKeys.includes(mOut[2]), `${spec.file} unexpected ${mOut[1]} output key: ${mOut[2]}`);
        const srcStep = stepsById.get(mOut[1]);
        assert.ok(
          srcStep.run.includes(mOut[2]),
          `${spec.file} ${mOut[1]} does not emit output key: ${mOut[2]}`
        );
      }
    }
  }

  // Validate bash -n syntax on ALL run: steps across ALL 4 workflows (anti-false-green)
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pudu-ci-bashn-"));
  try {
    for (const wf of EXPECTED_WORKFLOWS) {
      const content = fs.readFileSync(path.join(WORKFLOWS_DIR, wf), "utf8");
      assert.ok(!/^\s*continue-on-error\s*:/m.test(content), `${wf} must not use continue-on-error`);
      const steps = extractWorkflowSteps(content);
      let checkedRun = 0;
      for (let i = 0; i < steps.length; i += 1) {
        if (!steps[i].run) continue;
        checkedRun += 1;
        const p = path.join(tmp, `${wf}-${i}.sh`);
        fs.writeFileSync(p, steps[i].run, { mode: 0o700 });
        execFileSync("bash", ["-n", p], { stdio: ["ignore", "pipe", "pipe"] });
      }
      assert.ok(checkedRun >= 1, `${wf} must have at least one bash run: block validated`);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("ci-governance-generic.yml chains real dual_budget -> GITHUB_OUTPUT -> step_summary offline (pass, warn, fail 151/150, early-exit, security)", () => {
  const content = fs.readFileSync(path.join(WORKFLOWS_DIR, "ci-governance-generic.yml"), "utf8");
  const steps = extractWorkflowSteps(content);
  const dualBudgetRun = steps.find((s) => s.id === "dual_budget").run;
  const summaryRun = steps.find((s) => s.id === "step_summary").run;

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pudu-ci-gov-"));
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "pudu-ci-gov-out-"));
  try {
    const budgetDir = path.join(tmp, "core");
    fs.mkdirSync(budgetDir, { recursive: true });

    const runSummary = (summaryPath, overrides = {}) =>
      runBashScript(summaryRun, {
        cwd: tmp,
        env: {
          GITHUB_STEP_SUMMARY: summaryPath,
          JOB_STATUS: "success",
          CHECKOUT_OUTCOME: "success",
          SETUP_NODE_OUTCOME: "success",
          GITLEAKS_OUTCOME: "success",
          NODE_TESTS_OUTCOME: "success",
          EVAL_HARNESS_OUTCOME: "success",
          REGISTRY_CHECK_OUTCOME: "success",
          MERMAID_LINT_OUTCOME: "success",
          DUAL_BUDGET_OUTCOME: "success",
          RUN_GITLEAKS: "true",
          HAS_NODE_TESTS: "true",
          HAS_EVAL: "true",
          HAS_REGISTRY: "true",
          HAS_MERMAID: "true",
          HAS_BUDGET: "true",
          BUDGET_MAX_LINES: "150",
          BUDGET_MAX_BYTES: "10000",
          BUDGET_WARN_PCT: "80",
          ...overrides,
        },
      });

    // 1. PASS (< 80%) + append-only preservation
    fs.writeFileSync(path.join(budgetDir, "a.md"), "line\n".repeat(30));
    const ghOut1 = path.join(tmp, "out1.txt");
    const sum1 = path.join(tmp, "summary1.md");
    fs.writeFileSync(sum1, "<!-- existing caller summary -->\n");
    const dbPass = runBashScript(dualBudgetRun, {
      cwd: tmp,
      env: {
        GITHUB_WORKSPACE: tmp,
        GITHUB_OUTPUT: ghOut1,
        BUDGET_DIR: "core",
        MAX_LINES: "150",
        MAX_BYTES: "10000",
        WARN_PCT: "80",
      },
    });
    assert.equal(dbPass.status, 0, dbPass.stderr);
    const out1 = parseGithubOutput(ghOut1);
    assert.deepEqual(out1, {
      files_checked: "1",
      max_lines_pct: "20",
      max_bytes_pct: "1",
      warn_count: "0",
      fail_count: "0",
    });
    const resSum1 = runSummary(sum1, {
      BUDGET_FILES_CHECKED: out1.files_checked,
      BUDGET_MAX_LINES_PCT: out1.max_lines_pct,
      BUDGET_MAX_BYTES_PCT: out1.max_bytes_pct,
      BUDGET_WARN_COUNT: out1.warn_count,
      BUDGET_FAIL_COUNT: out1.fail_count,
    });
    assert.equal(resSum1.status, 0, resSum1.stderr);
    const md1 = fs.readFileSync(sum1, "utf8");
    assert.ok(md1.startsWith("<!-- existing caller summary -->\n"), "Must append (>>) without truncating");
    assert.ok(md1.includes("### Governance & Docs-as-Code CI Summary — ✅ PASS"));
    for (const gate of ["Gitleaks", "node --test", "Eval Harness", "Registry Check", "Mermaid Lint", "Dual Budget"]) {
      assert.ok(md1.includes(`| **${gate}** | ✅ PASS |`), `Missing PASS row for ${gate}`);
    }
    assert.ok(md1.includes("Max lines: `20%` · Max bytes: `1%` (files: `1`, warn: `0`, exceeded: `0`"));

    // 2. WARN (>= 80% and <= 100%)
    fs.writeFileSync(path.join(budgetDir, "b.md"), "line\n".repeat(126)); // 84%
    const ghOut2 = path.join(tmp, "out2.txt");
    const sum2 = path.join(tmp, "summary2.md");
    const dbWarn = runBashScript(dualBudgetRun, {
      cwd: tmp,
      env: {
        GITHUB_WORKSPACE: tmp,
        GITHUB_OUTPUT: ghOut2,
        BUDGET_DIR: "core",
        MAX_LINES: "150",
        MAX_BYTES: "10000",
        WARN_PCT: "80",
      },
    });
    assert.equal(dbWarn.status, 0, dbWarn.stderr);
    const out2 = parseGithubOutput(ghOut2);
    assert.equal(out2.warn_count, "1");
    assert.equal(out2.fail_count, "0");
    assert.equal(out2.max_lines_pct, "84");
    const resSum2 = runSummary(sum2, {
      BUDGET_FILES_CHECKED: out2.files_checked,
      BUDGET_MAX_LINES_PCT: out2.max_lines_pct,
      BUDGET_MAX_BYTES_PCT: out2.max_bytes_pct,
      BUDGET_WARN_COUNT: out2.warn_count,
      BUDGET_FAIL_COUNT: out2.fail_count,
    });
    assert.equal(resSum2.status, 0);
    const md2 = fs.readFileSync(sum2, "utf8");
    assert.ok(md2.includes("| **Dual Budget** | ⚠️ PASS (warn) |"));
    assert.ok(md2.includes("Max lines: `84%`"));

    // 3. FAIL (151/150 lines -> integer division 100%, MUST still write GITHUB_OUTPUT before exit 1)
    fs.writeFileSync(path.join(budgetDir, "c.md"), "line\n".repeat(151));
    const ghOut3 = path.join(tmp, "out3.txt");
    const sum3 = path.join(tmp, "summary3.md");
    const dbFail = runBashScript(dualBudgetRun, {
      cwd: tmp,
      env: {
        GITHUB_WORKSPACE: tmp,
        GITHUB_OUTPUT: ghOut3,
        BUDGET_DIR: "core",
        MAX_LINES: "150",
        MAX_BYTES: "10000",
        WARN_PCT: "80",
      },
    });
    assert.equal(dbFail.status, 1);
    const out3 = parseGithubOutput(ghOut3);
    assert.equal(out3.fail_count, "1");
    assert.equal(out3.max_lines_pct, "100");
    const resSum3 = runSummary(sum3, {
      JOB_STATUS: "failure",
      DUAL_BUDGET_OUTCOME: "failure",
      BUDGET_FILES_CHECKED: out3.files_checked,
      BUDGET_MAX_LINES_PCT: out3.max_lines_pct,
      BUDGET_MAX_BYTES_PCT: out3.max_bytes_pct,
      BUDGET_WARN_COUNT: out3.warn_count,
      BUDGET_FAIL_COUNT: out3.fail_count,
    });
    assert.equal(resSum3.status, 0);
    const md3 = fs.readFileSync(sum3, "utf8");
    assert.ok(md3.includes("### Governance & Docs-as-Code CI Summary — ❌ FAIL"));
    assert.ok(md3.includes("| **Dual Budget** | ❌ FAIL | Max lines: `100%`"));
    assert.ok(md3.includes("exceeded: `1`"));

    // 3b. F-17 regression: 151 lines WITHOUT trailing newline MUST fail (wc -l off-by-1 used to return 150)
    const noNlDir = path.join(tmp, "no-nl-core");
    fs.mkdirSync(noNlDir, { recursive: true });
    fs.writeFileSync(path.join(noNlDir, "exact-150-nonl.md"), "line\n".repeat(149) + "line");
    fs.writeFileSync(path.join(noNlDir, "empty.md"), "");
    fs.writeFileSync(path.join(noNlDir, "single-nonl.md"), "hello");
    const dbNoNlPass = runBashScript(dualBudgetRun, {
      cwd: tmp,
      env: {
        GITHUB_WORKSPACE: tmp,
        BUDGET_DIR: "no-nl-core",
        MAX_LINES: "150",
        MAX_BYTES: "10000",
        WARN_PCT: "80",
      },
    });
    assert.equal(dbNoNlPass.status, 0, dbNoNlPass.stderr);
    assert.ok(dbNoNlPass.stdout.includes("empty.md: 0/150 lines"));
    assert.ok(dbNoNlPass.stdout.includes("single-nonl.md: 1/150 lines"));
    assert.ok(dbNoNlPass.stdout.includes("exact-150-nonl.md: 150/150 lines"));

    fs.writeFileSync(path.join(noNlDir, "over-151-nonl.md"), "line\n".repeat(150) + "line");
    const ghOutNoNl = path.join(tmp, "out-nonl.txt");
    const dbNoNlFail = runBashScript(dualBudgetRun, {
      cwd: tmp,
      env: {
        GITHUB_WORKSPACE: tmp,
        GITHUB_OUTPUT: ghOutNoNl,
        BUDGET_DIR: "no-nl-core",
        MAX_LINES: "150",
        MAX_BYTES: "10000",
        WARN_PCT: "80",
      },
    });
    assert.equal(dbNoNlFail.status, 1, "151-line file without trailing newline MUST exceed 150-line budget");
    assert.ok(dbNoNlFail.stdout.includes("over-151-nonl.md: 151/150 lines"));
    assert.equal(parseGithubOutput(ghOutNoNl).fail_count, "1");

    // 4. Early-exit (0 .md files -> exit 2, no GITHUB_OUTPUT) + pre-gate setup failure
    const emptyDir = path.join(tmp, "empty-core");
    fs.mkdirSync(emptyDir, { recursive: true });
    const ghOut4 = path.join(tmp, "out4.txt");
    const dbEarly = runBashScript(dualBudgetRun, {
      cwd: tmp,
      env: {
        GITHUB_WORKSPACE: tmp,
        GITHUB_OUTPUT: ghOut4,
        BUDGET_DIR: "empty-core",
        MAX_LINES: "150",
        MAX_BYTES: "10000",
        WARN_PCT: "80",
      },
    });
    assert.equal(dbEarly.status, 2);
    const sum4 = path.join(tmp, "summary4.md");
    const resSum4 = runSummary(sum4, {
      JOB_STATUS: "failure",
      CHECKOUT_OUTCOME: "failure",
      SETUP_NODE_OUTCOME: "skipped",
      DUAL_BUDGET_OUTCOME: "failure",
      BUDGET_FILES_CHECKED: "",
      BUDGET_MAX_LINES_PCT: "",
      BUDGET_MAX_BYTES_PCT: "",
      BUDGET_WARN_COUNT: "",
      BUDGET_FAIL_COUNT: "",
    });
    assert.equal(resSum4.status, 0);
    const md4 = fs.readFileSync(sum4, "utf8");
    assert.ok(md4.includes("Pre-gate setup issue"));
    assert.ok(md4.includes("Failed before scan (N/A)"));

    // 5. Hostile env strings -> strict allowlist / N/A fallback (zero injection)
    const sum5 = path.join(tmp, "summary5.md");
    const resSum5 = runSummary(sum5, {
      JOB_STATUS: "success | <script>alert(1)</script>",
      GITLEAKS_OUTCOME: "success\n| **Injected** | ✅ PASS |",
      BUDGET_MAX_LINES_PCT: "08; rm -rf /",
      BUDGET_FILES_CHECKED: "1",
      BUDGET_MAX_BYTES_PCT: "10",
      BUDGET_WARN_COUNT: "0",
      BUDGET_FAIL_COUNT: "0",
    });
    assert.equal(resSum5.status, 0);
    const md5 = fs.readFileSync(sum5, "utf8");
    assert.ok(!md5.includes("<script>"));
    assert.ok(!md5.includes("Injected"));
    assert.ok(!md5.includes("rm -rf"));
    assert.ok(md5.includes("⚪ UNKNOWN"));
    assert.ok(md5.includes("| **Dual Budget** | ✅ PASS | N/A |"));

    // 6. Empty GITHUB_STEP_SUMMARY -> warning + exit 0
    const resEmpty = runSummary("", {});
    assert.equal(resEmpty.status, 0);
    assert.match(resEmpty.stdout, /::warning::GITHUB_STEP_SUMMARY is not set/);

    // 7. Symlink, dangling symlink, and directory targets -> fail-closed exit 2 (external target untouched/not created)
    const extTarget = path.join(outside, "sentinel.txt");
    fs.writeFileSync(extTarget, "DO_NOT_TOUCH\n");
    const symExisting = path.join(tmp, "sym-existing.md");
    fs.symlinkSync(extTarget, symExisting);
    const danglingTarget = path.join(outside, "never-create.txt");
    const symDangling = path.join(tmp, "sym-dangling.md");
    fs.symlinkSync(danglingTarget, symDangling);
    const dirTarget = path.join(tmp, "dir-target");
    fs.mkdirSync(dirTarget);

    for (const badPath of [symExisting, symDangling, dirTarget]) {
      const rSum = runSummary(badPath, {});
      assert.equal(rSum.status, 2, `Expected exit 2 for summary target: ${badPath}`);
      const rOut = runBashScript(dualBudgetRun, {
        cwd: tmp,
        env: {
          GITHUB_WORKSPACE: tmp,
          GITHUB_OUTPUT: badPath,
          BUDGET_DIR: "core",
          MAX_LINES: "150",
          MAX_BYTES: "10000",
          WARN_PCT: "80",
        },
      });
      assert.equal(rOut.status, 2, `Expected exit 2 for GITHUB_OUTPUT target: ${badPath}`);
    }
    assert.equal(fs.readFileSync(extTarget, "utf8"), "DO_NOT_TOUCH\n");
    assert.equal(fs.existsSync(danglingTarget), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test("ci-node-fast.yml executes real step_summary offline across Fast Tests precedence, docs-only, setup fail, and symlink checks", () => {
  const content = fs.readFileSync(path.join(WORKFLOWS_DIR, "ci-node-fast.yml"), "utf8");
  const steps = extractWorkflowSteps(content);
  const summaryRun = steps.find((s) => s.id === "step_summary").run;

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pudu-ci-fast-"));
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "pudu-ci-fast-out-"));
  try {
    const runFastSummary = (summaryPath, overrides = {}) =>
      runBashScript(summaryRun, {
        cwd: tmp,
        env: {
          GITHUB_STEP_SUMMARY: summaryPath,
          JOB_STATUS: "success",
          CHECKOUT_OUTCOME: "success",
          SETUP_NODE_OUTCOME: "success",
          GITLEAKS_OUTCOME: "success",
          MERMAID_LINT_OUTCOME: "skipped",
          SPDX_GATE_OUTCOME: "success",
          PYTHON_REQ_OUTCOME: "skipped",
          INSTALL_DEPS_OUTCOME: "skipped",
          UNIT_TESTS_NPM_OUTCOME: "skipped",
          UNIT_TESTS_NODE_OUTCOME: "success",
          DOCS_ONLY: "false",
          RUN_UNIT_TESTS: "true",
          INSTALL_DEPS_ENABLED: "false",
          HAS_MERMAID: "false",
          HAS_PYTHON_REQ: "false",
          HAS_NODE_TEST_FILES: "true",
          ...overrides,
        },
      });

    // 1. All PASS (node --test, install-deps: false) + append-only
    const s1 = path.join(tmp, "s1.md");
    fs.writeFileSync(s1, "prior\n");
    const r1 = runFastSummary(s1);
    assert.equal(r1.status, 0, r1.stderr);
    const md1 = fs.readFileSync(s1, "utf8");
    assert.ok(md1.startsWith("prior\n"));
    assert.ok(md1.includes("### Node.js Fast Lane CI Summary — ✅ PASS"));
    assert.ok(md1.includes("| **Gitleaks** | ✅ PASS | SHA-256 verified CLI |"));
    assert.ok(md1.includes("| **Mermaid Lint** | ⏭️ SKIPPED | Not configured |"));
    assert.ok(md1.includes("| **SPDX Gate** | ✅ PASS | Lockfile policy (fail-closed) |"));
    assert.ok(md1.includes("| **Python Requirements** | ⏭️ SKIPPED | Not configured |"));
    assert.ok(md1.includes("| **Fast Tests** | ✅ PASS | `node --test` (install-deps: false) |"));

    // 2. docs-only: true -> SPDX & Fast Tests SKIPPED (Docs-only skip)
    const s2 = path.join(tmp, "s2.md");
    const r2 = runFastSummary(s2, {
      SETUP_NODE_OUTCOME: "skipped",
      SPDX_GATE_OUTCOME: "skipped",
      UNIT_TESTS_NODE_OUTCOME: "skipped",
      DOCS_ONLY: "true",
      INSTALL_DEPS_ENABLED: "true",
      HAS_NODE_TEST_FILES: "false",
    });
    assert.equal(r2.status, 0);
    const md2 = fs.readFileSync(s2, "utf8");
    assert.ok(md2.includes("| **SPDX Gate** | ⏭️ SKIPPED | Docs-only skip |"));
    assert.ok(md2.includes("| **Fast Tests** | ⏭️ SKIPPED | Docs-only skip |"));

    // 3. install_deps failure MUST NOT be masked as SKIPPED
    const s3 = path.join(tmp, "s3.md");
    const r3 = runFastSummary(s3, {
      JOB_STATUS: "failure",
      INSTALL_DEPS_OUTCOME: "failure",
      UNIT_TESTS_NPM_OUTCOME: "skipped",
      UNIT_TESTS_NODE_OUTCOME: "skipped",
      INSTALL_DEPS_ENABLED: "true",
      HAS_NODE_TEST_FILES: "false",
    });
    assert.equal(r3.status, 0);
    const md3 = fs.readFileSync(s3, "utf8");
    assert.ok(md3.includes("### Node.js Fast Lane CI Summary — ❌ FAIL"));
    assert.ok(md3.includes("| **Fast Tests** | ❌ FAIL | npm ci failure |"));

    // 4. setup_node failure -> explicit Pre-gate setup alert
    const s4 = path.join(tmp, "s4.md");
    const r4 = runFastSummary(s4, {
      JOB_STATUS: "failure",
      SETUP_NODE_OUTCOME: "failure",
      SPDX_GATE_OUTCOME: "skipped",
      UNIT_TESTS_NODE_OUTCOME: "skipped",
    });
    assert.equal(r4.status, 0);
    const md4 = fs.readFileSync(s4, "utf8");
    assert.ok(md4.includes("Pre-gate setup issue"));
    assert.ok(md4.includes("Setup Node.js = ❌ FAIL"));

    // 5. Hostile env strings -> UNKNOWN (zero injection)
    const s5 = path.join(tmp, "s5.md");
    const r5 = runFastSummary(s5, {
      UNIT_TESTS_NPM_OUTCOME: "success | injected",
    });
    assert.equal(r5.status, 0);
    const md5 = fs.readFileSync(s5, "utf8");
    assert.ok(!md5.includes("injected"));
    assert.ok(md5.includes("| **Fast Tests** | ⚪ UNKNOWN | Unrecognized step outcome |"));

    // 6. Empty GITHUB_STEP_SUMMARY -> exit 0 + warning
    const rEmpty = runFastSummary("");
    assert.equal(rEmpty.status, 0);
    assert.match(rEmpty.stdout, /::warning::GITHUB_STEP_SUMMARY is not set/);

    // 7. Symlink, dangling symlink, and directory -> fail-closed exit 2
    const extTarget = path.join(outside, "sentinel.txt");
    fs.writeFileSync(extTarget, "INTACT\n");
    const symExisting = path.join(tmp, "sym-existing.md");
    fs.symlinkSync(extTarget, symExisting);
    const danglingTarget = path.join(outside, "never-create.txt");
    const symDangling = path.join(tmp, "sym-dangling.md");
    fs.symlinkSync(danglingTarget, symDangling);
    const dirTarget = path.join(tmp, "dir-target");
    fs.mkdirSync(dirTarget);

    for (const badPath of [symExisting, symDangling, dirTarget]) {
      const rBad = runFastSummary(badPath);
      assert.equal(rBad.status, 2, `Expected exit 2 for bad summary path: ${badPath}`);
    }
    assert.equal(fs.readFileSync(extTarget, "utf8"), "INTACT\n");
    assert.equal(fs.existsSync(danglingTarget), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test("ci-node-fast.yml and security-weekly.yml enforce identical SPDX HARD_VETO_ALL_RE and HARD_VETO_PROD_RE", () => {
  const fast = fs.readFileSync(path.join(WORKFLOWS_DIR, "ci-node-fast.yml"), "utf8");
  const weekly = fs.readFileSync(path.join(WORKFLOWS_DIR, "security-weekly.yml"), "utf8");

  const extractRegex = (src, name) => {
    const m = src.match(new RegExp(`const ${name} = \\/(.+)\\/([a-z]*);`));
    assert.ok(m, `Missing ${name}`);
    return { pattern: m[1], flags: m[2], re: new RegExp(m[1], m[2]) };
  };

  const fastAll = extractRegex(fast, "HARD_VETO_ALL_RE");
  const weeklyAll = extractRegex(weekly, "HARD_VETO_ALL_RE");
  assert.equal(fastAll.pattern, weeklyAll.pattern);
  assert.equal(fastAll.flags, weeklyAll.flags);

  const fastProd = extractRegex(fast, "HARD_VETO_PROD_RE");
  const weeklyProd = extractRegex(weekly, "HARD_VETO_PROD_RE");
  assert.equal(fastProd.pattern, weeklyProd.pattern);
  assert.equal(fastProd.flags, weeklyProd.flags);

  const mustBlockAll = [
    "GPL-3.0-only",
    "AGPL-3.0-or-later",
    "SSPL-1.0",
    "BUSL-1.1",
    "FSL-1.1-MIT",
    "EUPL-1.2",
    "CPAL-1.0",
    "OSL-3.0",
    "BSL-1.1",
    "Elastic-2.0",
    "PolyForm-Noncommercial-1.0.0",
    "CC-BY-NC-4.0",
    "CC-BY-ND-4.0",
    "CC-BY-SA-4.0",
    "UNLICENSED",
  ];
  for (const id of mustBlockAll) {
    assert.equal(fastAll.re.test(id), true, `Expected HARD_VETO_ALL_RE to block ${id}`);
  }

  const mustAllowAll = ["MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD", "BSL-1.0", "CC-BY-4.0", "MPL-2.0"];
  for (const id of mustAllowAll) {
    assert.equal(fastAll.re.test(id), false, `Expected HARD_VETO_ALL_RE not to block ${id}`);
  }

  for (const id of ["LGPL-2.1-only", "LGPL-3.0-or-later", "MPL-2.0"]) {
    assert.equal(fastProd.re.test(id), true, `Expected HARD_VETO_PROD_RE to block ${id}`);
  }
});

test("ci-node-fast.yml and security-weekly.yml expose strict-provenance (default true), sbom-out, and python-requirements with exact parity", () => {
  const fastText = fs.readFileSync(path.join(WORKFLOWS_DIR, "ci-node-fast.yml"), "utf8");
  const weeklyText = fs.readFileSync(path.join(WORKFLOWS_DIR, "security-weekly.yml"), "utf8");

  for (const [label, text] of [
    ["ci-node-fast.yml", fastText],
    ["security-weekly.yml", weeklyText],
  ]) {
    assert.match(
      text,
      /^\s+strict-provenance:\n(?:.*\n){1,4}\s+type:\s*boolean\n\s+default:\s*true/m,
      `${label} must declare optional boolean input strict-provenance defaulting to true`
    );
    assert.match(
      text,
      /^\s+sbom-out:\n(?:.*\n){1,4}\s+type:\s*string\n\s+default:\s*""/m,
      `${label} must declare optional string input sbom-out defaulting to ""`
    );
    assert.match(
      text,
      /^\s+python-requirements:\n(?:.*\n){1,4}\s+type:\s*string\n\s+default:\s*""/m,
      `${label} must declare optional string input python-requirements defaulting to ""`
    );
    assert.ok(!text.includes("actions/upload-artifact"), `${label} must not add actions/upload-artifact`);
  }

  const fastSteps = extractWorkflowSteps(fastText);
  const weeklySteps = extractWorkflowSteps(weeklyText);
  const fastSpdx = fastSteps.find((s) => s.id === "spdx_gate");
  const weeklySpdx = weeklySteps.find((s) => s.id === "spdx_gate");
  const fastPyReq = fastSteps.find((s) => s.id === "python_requirements_gate");
  const weeklyPyReq = weeklySteps.find((s) => s.id === "python_requirements_gate");
  const fastSetupNode = fastSteps.find((s) => s.id === "setup_node");
  const weeklySetupNode = weeklySteps.find((s) => s.id === "setup_node");
  assert.ok(fastSpdx && fastSpdx.run, "ci-node-fast.yml missing spdx_gate run block");
  assert.ok(weeklySpdx && weeklySpdx.run, "security-weekly.yml missing spdx_gate run block");
  assert.ok(fastPyReq && fastPyReq.run, "ci-node-fast.yml missing python_requirements_gate run block");
  assert.ok(weeklyPyReq && weeklyPyReq.run, "security-weekly.yml missing python_requirements_gate run block");
  assert.ok(fastSetupNode && fastSetupNode.ifExpr.includes("!inputs.docs-only"), "ci-node-fast setup_node if must run when !inputs.docs-only");
  assert.ok(weeklySetupNode && weeklySetupNode.ifExpr.includes("inputs.python-requirements != ''"), "security-weekly setup_node if must include python-requirements");

  for (const [label, spdx, pyReq] of [
    ["ci-node-fast.yml", fastSpdx, fastPyReq],
    ["security-weekly.yml", weeklySpdx, weeklyPyReq],
  ]) {
    assert.equal(spdx.env.STRICT_PROVENANCE, "${{ inputs.strict-provenance }}", `${label} missing STRICT_PROVENANCE env`);
    assert.equal(spdx.env.SBOM_OUT, "${{ inputs.sbom-out }}", `${label} missing SBOM_OUT env`);
    assert.equal(pyReq.env.PYTHON_REQUIREMENTS, "${{ inputs.python-requirements }}", `${label} missing PYTHON_REQUIREMENTS env`);
  }

  assert.equal(
    fastSpdx.run,
    weeklySpdx.run,
    "ci-node-fast.yml and security-weekly.yml spdx_gate scripts must maintain exact parity"
  );
  assert.equal(
    fastPyReq.run,
    weeklyPyReq.run,
    "ci-node-fast.yml and security-weekly.yml python_requirements_gate scripts must maintain exact parity"
  );
});

test("spdx_gate executes offline: strict-provenance (PASS/FAIL), CycloneDX 1.5 sbom-out (0600, determinism, summary), and S6 confinement", () => {
  const fastSpdxRun = extractWorkflowSteps(
    fs.readFileSync(path.join(WORKFLOWS_DIR, "ci-node-fast.yml"), "utf8")
  ).find((s) => s.id === "spdx_gate").run;
  const weeklySpdxRun = extractWorkflowSteps(
    fs.readFileSync(path.join(WORKFLOWS_DIR, "security-weekly.yml"), "utf8")
  ).find((s) => s.id === "spdx_gate").run;

  const sri512 = (seed) => `sha512-${crypto.createHash("sha512").update(seed).digest("base64")}`;
  const sri256 = (seed) => `sha256-${crypto.createHash("sha256").update(seed).digest("base64")}`;
  const sri384 = (seed) => `sha384-${crypto.createHash("sha384").update(seed).digest("base64")}`;

  const validLockfile = {
    name: "example-app",
    version: "1.0.0",
    lockfileVersion: 3,
    packages: {
      "": {
        name: "example-app",
        version: "1.0.0",
        workspaces: ["packages/*"],
      },
      "packages/local-lib": {
        name: "@acme/local-lib",
        version: "0.1.0",
        license: "MIT",
      },
      "packages/unlicensed-local": {
        version: "0.1.0",
      },
      "node_modules/@acme/local-lib": {
        resolved: "packages/local-lib",
        link: true,
      },
      "node_modules/alpha": {
        version: "1.2.3",
        license: "MIT",
        resolved: "https://registry.npmjs.org/alpha/-/alpha-1.2.3.tgz",
        integrity: sri512("alpha@1.2.3"),
      },
      "node_modules/@scope/beta": {
        version: "2.0.0",
        license: "(MIT OR GPL-3.0-only)",
        resolved: "https://registry.npmjs.org/@scope/beta/-/beta-2.0.0.tgz",
        integrity: `${sri256("beta@2.0.0")} ${sri384("beta@2.0.0")}`,
      },
      "node_modules/@scope/beta/node_modules/bundled-helper": {
        version: "0.5.0",
        license: "ISC",
        inBundle: true,
      },
      "node_modules/dev-tool": {
        version: "3.1.0",
        dev: true,
        license: "Apache-2.0",
        resolved: "https://registry.npmjs.org/dev-tool/-/dev-tool-3.1.0.tgz",
        integrity: sri512("dev-tool@3.1.0"),
      },
    },
  };

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pudu-ci-spdx-"));
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "pudu-ci-spdx-out-"));
  try {
    const writeLock = (name, obj) => {
      fs.writeFileSync(path.join(tmp, name), JSON.stringify(obj, null, 2));
    };
    const runSpdx = (script, overrides = {}) =>
      runBashScript(script, {
        cwd: tmp,
        env: {
          LOCKFILES: "package-lock.json",
          ALLOW_PROD_EXTRA: "",
          ALLOW_PROD_PKG_EXCEPTIONS: "",
          ALLOW_DEV_EXTRA: "",
          STRICT_PROVENANCE: "false",
          SBOM_OUT: "",
          ...overrides,
        },
      });

    writeLock("package.json", { name: "example-app", version: "1.0.0", workspaces: ["packages/*"] });
    fs.mkdirSync(path.join(tmp, "packages", "local-lib"), { recursive: true });
    fs.mkdirSync(path.join(tmp, "packages", "unlicensed-local"), { recursive: true });
    writeLock("packages/local-lib/package.json", { name: "@acme/local-lib", version: "0.1.0", license: "MIT" });
    writeLock("packages/unlicensed-local/package.json", { name: "@acme/unlicensed-local", version: "0.1.0", private: true });
    writeLock("package-lock.json", validLockfile);

    // 1. strict-provenance: true PASS + CycloneDX 1.5 SBOM + 0600 + determinism + $GITHUB_STEP_SUMMARY (both workflows)
    const sumFast = path.join(tmp, "summary-fast.md");
    fs.writeFileSync(sumFast, "<!-- prior -->\n");
    const rFast = runSpdx(fastSpdxRun, {
      STRICT_PROVENANCE: "true",
      SBOM_OUT: "reports/sbom-fast.cdx.json",
      GITHUB_STEP_SUMMARY: sumFast,
    });
    assert.equal(rFast.status, 0, rFast.stderr);
    const fastOut = JSON.parse(rFast.stdout);
    assert.equal(fastOut.failures_count, 0);
    assert.equal(fastOut.strict_provenance, true);
    assert.equal(fastOut.sbom.specVersion, "1.5");
    assert.equal(fastOut.sbom.components_count, 5);
    assert.match(fastOut.sbom.sha256, /^[0-9a-f]{64}$/);

    const sbomFastPath = path.join(tmp, "reports", "sbom-fast.cdx.json");
    const sbomFastStat = fs.lstatSync(sbomFastPath);
    assert.equal(sbomFastStat.isFile(), true);
    assert.equal(sbomFastStat.mode & 0o777, 0o600, "SBOM file must have 0600 permissions");

    const sbomRaw1 = fs.readFileSync(sbomFastPath, "utf8");
    const actualSha = crypto.createHash("sha256").update(sbomRaw1, "utf8").digest("hex");
    assert.equal(actualSha, fastOut.sbom.sha256);

    const cdx = JSON.parse(sbomRaw1);
    assert.equal(cdx.$schema, "http://cyclonedx.org/schema/bom-1.5.schema.json");
    assert.equal(cdx.bomFormat, "CycloneDX");
    assert.equal(cdx.specVersion, "1.5");
    assert.equal(cdx.version, 1);
    assert.equal(cdx.metadata.component.name, "example-app");
    assert.equal(cdx.metadata.component.version, "1.0.0");
    assert.equal(cdx.components.length, 5);
    const betaComp = cdx.components.find((c) => c.group === "@scope" && c.name === "beta");
    assert.ok(betaComp, "Expected scoped @scope/beta component");
    assert.equal(betaComp.purl, "pkg:npm/%40scope/beta@2.0.0");
    assert.deepEqual(betaComp.licenses, [{ license: { id: "MIT" } }]);
    assert.equal(betaComp.hashes.length, 2);
    const localComp = cdx.components.find((c) => c.name === "@acme/local-lib");
    assert.ok(localComp, "Expected local workspace component");
    assert.equal(localComp.purl, undefined);

    const summaryMd = fs.readFileSync(sumFast, "utf8");
    assert.ok(summaryMd.startsWith("<!-- prior -->\n"), "Must append to GITHUB_STEP_SUMMARY without truncating");
    assert.ok(summaryMd.includes("specVersion: 1.5"));
    assert.ok(summaryMd.includes("`5`"));
    assert.ok(summaryMd.includes(`\`${actualSha}\``));

    // Run security-weekly spdx_gate on same lockfile -> byte-identical deterministic SBOM
    const sumWeekly = path.join(tmp, "summary-weekly.md");
    const rWeekly = runSpdx(weeklySpdxRun, {
      STRICT_PROVENANCE: "true",
      SBOM_OUT: "reports/sbom-weekly.cdx.json",
      GITHUB_STEP_SUMMARY: sumWeekly,
    });
    assert.equal(rWeekly.status, 0, rWeekly.stderr);
    const sbomRaw2 = fs.readFileSync(path.join(tmp, "reports", "sbom-weekly.cdx.json"), "utf8");
    assert.equal(sbomRaw2, sbomRaw1, "CycloneDX 1.5 SBOM must be deterministic across runs and workflows");
    assert.ok(fs.readFileSync(sumWeekly, "utf8").includes(`\`${actualSha}\``));

    // 2. Retrocompatibility: strict-provenance: false allows missing resolved/integrity,
    //    but ALWAYS rejects malformed present resolved/integrity + strict Base64 SRI round-trip + default true
    const legacyLock = {
      name: "legacy-app",
      version: "1.0.0",
      lockfileVersion: 3,
      packages: {
        "": { name: "legacy-app", version: "1.0.0" },
        "node_modules/minimal": { version: "1.0.0", license: "MIT" },
      },
    };
    writeLock("legacy-lock.json", legacyLock);
    const rLegacy = runSpdx(fastSpdxRun, {
      LOCKFILES: "legacy-lock.json",
      STRICT_PROVENANCE: "false",
    });
    assert.equal(rLegacy.status, 0, rLegacy.stderr);

    // Default when STRICT_PROVENANCE is empty/omitted MUST be fail-closed true
    const rDefaultStrict = runSpdx(fastSpdxRun, {
      LOCKFILES: "legacy-lock.json",
      STRICT_PROVENANCE: "",
    });
    assert.equal(rDefaultStrict.status, 1, "Empty STRICT_PROVENANCE must default to strict fail-closed true");
    assert.ok(rDefaultStrict.stderr.includes("missing_resolved_url"));

    // Even with STRICT_PROVENANCE: "false", present malformed resolved or integrity MUST fail
    const alwaysValidatedCases = [
      {
        name: "bad-url-under-false",
        pkg: { version: "1.0.0", license: "MIT", resolved: "https://evil.example.com/pkg/-/pkg-1.0.0.tgz" },
        reason: "invalid_resolved_url",
      },
      {
        name: "dotdot-url-under-false",
        pkg: { version: "1.0.0", license: "MIT", resolved: "https://registry.npmjs.org/foo/../bar.tgz" },
        reason: "invalid_resolved_url",
      },
      {
        name: "empty-query-url-under-false",
        pkg: { version: "1.0.0", license: "MIT", resolved: "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz?" },
        reason: "invalid_resolved_url",
      },
      {
        name: "empty-hash-url-under-false",
        pkg: { version: "1.0.0", license: "MIT", resolved: "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz#" },
        reason: "invalid_resolved_url",
      },
      {
        name: "null-resolved-under-false",
        pkg: { version: "1.0.0", license: "MIT", resolved: null },
        reason: "invalid_resolved_url",
      },
      {
        name: "noncanonical-b64-sha256",
        pkg: { version: "1.0.0", license: "MIT", integrity: `sha256-${"A".repeat(42)}B=` },
        reason: "invalid_integrity_sri",
      },
      {
        name: "noncanonical-b64-sha512",
        pkg: { version: "1.0.0", license: "MIT", integrity: `sha512-${"A".repeat(85)}B==` },
        reason: "invalid_integrity_sri",
      },
      {
        name: "sha384-with-pad",
        pkg: { version: "1.0.0", license: "MIT", integrity: `sha384-${"A".repeat(63)}=` },
        reason: "invalid_integrity_sri",
      },
      {
        name: "sri-newline-injection",
        pkg: { version: "1.0.0", license: "MIT", integrity: `${sri256("a")}\n${sri256("b")}` },
        reason: "invalid_integrity_sri",
      },
    ];
    for (const tc of alwaysValidatedCases) {
      const lockName = `always-${tc.name}.json`;
      writeLock(lockName, {
        name: "legacy-app",
        version: "1.0.0",
        lockfileVersion: 3,
        packages: { "": { name: "legacy-app", version: "1.0.0" }, "node_modules/pkg": tc.pkg },
      });
      const res = runSpdx(fastSpdxRun, { LOCKFILES: lockName, STRICT_PROVENANCE: "false" });
      assert.equal(res.status, 1, `Expected exit 1 under strict-provenance=false for ${tc.name}`);
      assert.ok(res.stderr.includes(tc.reason), `Expected ${tc.reason} for ${tc.name}: ${res.stderr}`);
    }

    // 2b. Workspace spoofing hardening (external/ghost/GPL-on-disk/symlink/prod->dev/corrupt workspaces MUST fail)
    fs.mkdirSync(path.join(tmp, "packages", "gpl-local"), { recursive: true });
    writeLock("packages/gpl-local/package.json", { name: "@acme/gpl-local", version: "0.1.0", license: "GPL-3.0-only" });
    fs.mkdirSync(path.join(tmp, "packages", "dev-mpl"), { recursive: true });
    writeLock("packages/dev-mpl/package.json", { name: "@acme/dev-mpl", version: "0.1.0", license: "MPL-2.0" });
    fs.mkdirSync(path.join(tmp, "packages", "badjson-local"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "packages", "badjson-local", "package.json"), "{invalid json");
    fs.symlinkSync(outside, path.join(tmp, "packages", "sym-local"));
    fs.writeFileSync(path.join(outside, "package.json"), JSON.stringify({ name: "@acme/sym-local", version: "0.1.0" }));

    const wsSpoofCases = [
      {
        name: "ghost-workspace-not-on-disk",
        pkgs: {
          "": { name: "example-app", version: "1.0.0", workspaces: ["packages/*"] },
          "packages/ghost": { version: "1.0.0" },
        },
        reasons: ["missing_workspace_manifest"],
      },
      {
        name: "gpl-on-disk-stripped-in-lock",
        pkgs: {
          "": { name: "example-app", version: "1.0.0", workspaces: ["packages/*"] },
          "packages/gpl-local": { name: "@acme/gpl-local", version: "0.1.0" },
        },
        reasons: ["hard_veto:GPL-3.0-only"],
      },
      {
        name: "gpl-on-disk-overwritten-mit-in-lock",
        pkgs: {
          "": { name: "example-app", version: "1.0.0", workspaces: ["packages/*"] },
          "packages/gpl-local": { name: "@acme/gpl-local", version: "0.1.0", license: "MIT" },
        },
        reasons: ["hard_veto:GPL-3.0-only"],
      },
      {
        name: "gpl-on-disk-spoofed-with-valid-resolved-and-sri",
        pkgs: {
          "": { name: "example-app", version: "1.0.0", workspaces: ["packages/*"] },
          "packages/gpl-local": {
            name: "@acme/gpl-local",
            version: "0.1.0",
            license: "MIT",
            resolved: "https://registry.npmjs.org/alpha/-/alpha-1.2.3.tgz",
            integrity: sri512("alpha@1.2.3"),
          },
        },
        reasons: ["unexpected_workspace_metadata", "hard_veto:GPL-3.0-only"],
      },
      {
        name: "gpl-on-disk-name-mismatch-under-strict-false",
        strict: "false",
        pkgs: {
          "": { name: "example-app", version: "1.0.0", workspaces: ["packages/*"] },
          "packages/gpl-local": { name: "@acme/spoofed", version: "0.1.0", license: "MIT" },
        },
        reasons: ["workspace_name_mismatch", "hard_veto:GPL-3.0-only"],
      },
      {
        name: "workspace-with-external-resolved",
        pkgs: {
          "": { name: "example-app", version: "1.0.0", workspaces: ["packages/*"] },
          "packages/unlicensed-local": { version: "0.1.0", resolved: "https://evil.example/x.tgz" },
        },
        reasons: ["unexpected_workspace_metadata", "invalid_resolved_url"],
      },
      {
        name: "ghost-link-target",
        pkgs: {
          "": { name: "example-app", version: "1.0.0", workspaces: ["packages/*"] },
          "node_modules/sneaky": { resolved: "packages/ghost", link: true, license: "MIT" },
        },
        reasons: ["invalid_resolved_url"],
      },
      {
        name: "prod-link-to-dev-workspace-downgrade",
        allowDev: "MPL-2.0",
        pkgs: {
          "": { name: "example-app", version: "1.0.0", workspaces: ["packages/*"] },
          "packages/dev-mpl": { name: "@acme/dev-mpl", version: "0.1.0", dev: true, license: "MPL-2.0" },
          "node_modules/@acme/dev-mpl": { resolved: "packages/dev-mpl", link: true },
        },
        reasons: ["invalid_resolved_url"],
      },
      {
        name: "symlink-workspace-dir-even-with-mit-and-strict-false",
        strict: "false",
        pkgs: {
          "": { name: "example-app", version: "1.0.0", workspaces: ["packages/*"] },
          "packages/sym-local": { name: "@acme/sym-local", version: "0.1.0", license: "MIT" },
        },
        reasons: ["invalid_workspace_manifest"],
      },
      {
        name: "corrupt-workspace-json-even-with-mit-and-strict-false",
        strict: "false",
        pkgs: {
          "": { name: "example-app", version: "1.0.0", workspaces: ["packages/*"] },
          "packages/badjson-local": { name: "@acme/badjson-local", version: "0.1.0", license: "MIT" },
        },
        reasons: ["invalid_workspace_manifest"],
      },
      {
        name: "invalid-empty-lock-license-with-valid-disk-mit",
        pkgs: {
          "": { name: "example-app", version: "1.0.0", workspaces: ["packages/*"] },
          "packages/local-lib": { name: "@acme/local-lib", version: "0.1.0", license: "" },
        },
        reasons: ["missing_license"],
      },
      {
        name: "undeclared-in-disk-root-package-json",
        pkgs: {
          "": { name: "example-app", version: "1.0.0", workspaces: ["vendor/*"] },
          "vendor/fake": { version: "1.0.0" },
        },
        reasons: ["missing_license"],
      },
    ];
    for (const tc of wsSpoofCases) {
      const lockName = `ws-${tc.name}.json`;
      writeLock(lockName, { name: "example-app", version: "1.0.0", lockfileVersion: 3, packages: tc.pkgs });
      const res = runSpdx(fastSpdxRun, {
        LOCKFILES: lockName,
        STRICT_PROVENANCE: tc.strict ?? "true",
        ALLOW_DEV_EXTRA: tc.allowDev ?? "",
      });
      assert.equal(res.status, 1, `Expected workspace spoof ${tc.name} to fail with exit 1`);
      for (const expectedReason of tc.reasons) {
        assert.ok(res.stderr.includes(expectedReason), `Expected ${expectedReason} for ${tc.name}: ${res.stderr}`);
      }
    }

    // 2c. CycloneDX 1.5 encodes SPDX '+' legacy suffix as expression, not license.id
    writeLock("plus-spdx.json", {
      name: "plus-app",
      version: "1.0.0",
      lockfileVersion: 3,
      packages: {
        "": { name: "plus-app", version: "1.0.0" },
        "node_modules/plus-pkg": {
          version: "1.0.0",
          license: "Apache-2.0+",
          resolved: "https://registry.npmjs.org/plus-pkg/-/plus-pkg-1.0.0.tgz",
          integrity: sri512("plus-pkg@1.0.0"),
        },
      },
    });
    const rPlus = runSpdx(fastSpdxRun, {
      LOCKFILES: "plus-spdx.json",
      ALLOW_PROD_EXTRA: "Apache-2.0+",
      STRICT_PROVENANCE: "true",
      SBOM_OUT: "reports/plus.cdx.json",
    });
    assert.equal(rPlus.status, 0, rPlus.stderr);
    const plusCdx = JSON.parse(fs.readFileSync(path.join(tmp, "reports", "plus.cdx.json"), "utf8"));
    assert.deepEqual(plusCdx.components[0].licenses, [{ expression: "Apache-2.0+" }]);

    // 3. strict-provenance: true FAIL cases (non-npmjs URL, invalid SRI, missing SRI/URL, unverified bundle)
    const provenanceFailCases = [
      {
        name: "non-npmjs-host",
        pkg: {
          version: "1.0.0",
          license: "MIT",
          resolved: "https://evil.example.com/pkg/-/pkg-1.0.0.tgz",
          integrity: sri512("pkg@1.0.0"),
        },
        reason: "invalid_resolved_url",
      },
      {
        name: "http-npmjs",
        pkg: {
          version: "1.0.0",
          license: "MIT",
          resolved: "http://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
          integrity: sri512("pkg@1.0.0"),
        },
        reason: "invalid_resolved_url",
      },
      {
        name: "invalid-sri-alg",
        pkg: {
          version: "1.0.0",
          license: "MIT",
          resolved: "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
          integrity: "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        },
        reason: "invalid_integrity_sri",
      },
      {
        name: "invalid-sri-len",
        pkg: {
          version: "1.0.0",
          license: "MIT",
          resolved: "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
          integrity: "sha512-AAAA==",
        },
        reason: "invalid_integrity_sri",
      },
      {
        name: "missing-sri",
        pkg: {
          version: "1.0.0",
          license: "MIT",
          resolved: "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
        },
        reason: "missing_integrity_sri",
      },
      {
        name: "missing-resolved",
        pkg: {
          version: "1.0.0",
          license: "MIT",
          integrity: sri512("pkg@1.0.0"),
        },
        reason: "missing_resolved_url",
      },
      {
        name: "unverified-bundle",
        pkg: {
          version: "1.0.0",
          license: "MIT",
          inBundle: true,
        },
        reason: "unverified_in_bundle_parent",
      },
    ];

    for (const tc of provenanceFailCases) {
      const lockName = `fail-${tc.name}.json`;
      writeLock(lockName, {
        name: "test-fail",
        version: "1.0.0",
        lockfileVersion: 3,
        packages: {
          "": { name: "test-fail", version: "1.0.0" },
          "node_modules/target-pkg": tc.pkg,
        },
      });
      const noWriteSbom = `fail-out-${tc.name}.cdx.json`;
      const failSummary = path.join(tmp, `summary-fail-${tc.name}.md`);
      const res = runSpdx(fastSpdxRun, {
        LOCKFILES: lockName,
        STRICT_PROVENANCE: "true",
        SBOM_OUT: noWriteSbom,
        GITHUB_STEP_SUMMARY: failSummary,
      });
      assert.equal(res.status, 1, `Expected exit 1 for ${tc.name}, got ${res.status}`);
      assert.ok(res.stderr.includes(tc.reason), `Expected ${tc.reason} in stderr for ${tc.name}: ${res.stderr}`);
      assert.equal(fs.existsSync(path.join(tmp, noWriteSbom)), false, `Must not write SBOM on failure (${tc.name})`);
      assert.equal(fs.existsSync(failSummary), false, `Must not write SBOM summary on failure (${tc.name})`);
    }

    // Invalid boolean for strict-provenance -> fail-closed exit 2
    const rBadBool = runSpdx(fastSpdxRun, { STRICT_PROVENANCE: "yes" });
    assert.equal(rBadBool.status, 2);

    // 4. S6 confinement blocks traversal, absolute paths, control/BiDi, symlinks, and directory targets (exit 2)
    const extTarget = path.join(outside, "sentinel.json");
    fs.writeFileSync(extTarget, "DO_NOT_TOUCH\n");
    const extDangling = path.join(outside, "never-create.json");
    fs.symlinkSync(outside, path.join(tmp, "linked_dir"));
    fs.symlinkSync(extTarget, path.join(tmp, "sym-existing.cdx.json"));
    fs.symlinkSync(extDangling, path.join(tmp, "sym-dangling.cdx.json"));
    fs.mkdirSync(path.join(tmp, "existing-dir"));

    const badSbomPaths = [
      "../escape.cdx.json",
      "reports/../../escape.cdx.json",
      path.join(outside, "abs.cdx.json"),
      "-leading-dash.cdx.json",
      "bad\nname.cdx.json",
      "bad\u202Ebidi.cdx.json",
      "linked_dir/escape.cdx.json",
      "sym-existing.cdx.json",
      "sym-dangling.cdx.json",
      "existing-dir",
      "reports/",
    ];

    for (const badOut of badSbomPaths) {
      const rBad = runSpdx(fastSpdxRun, {
        STRICT_PROVENANCE: "true",
        SBOM_OUT: badOut,
      });
      assert.equal(rBad.status, 2, `Expected fail-closed exit 2 for unsafe sbom-out: ${JSON.stringify(badOut)}`);
    }
    assert.equal(fs.readFileSync(extTarget, "utf8"), "DO_NOT_TOUCH\n");
    assert.equal(fs.existsSync(extDangling), false);
    assert.equal(fs.existsSync(path.join(outside, "escape.cdx.json")), false);

    // Symlink GITHUB_STEP_SUMMARY -> fail-closed exit 2 (external target untouched)
    const symSummary = path.join(tmp, "sym-summary.md");
    fs.symlinkSync(extTarget, symSummary);
    const rBadSummary = runSpdx(fastSpdxRun, {
      STRICT_PROVENANCE: "true",
      SBOM_OUT: "reports/sbom-sym-summary.cdx.json",
      GITHUB_STEP_SUMMARY: symSummary,
    });
    assert.equal(rBadSummary.status, 2);
    assert.equal(fs.readFileSync(extTarget, "utf8"), "DO_NOT_TOUCH\n");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test("python_requirements_gate executes offline: valid pins+hashes, negative rejections, S6 confinement, and summary chaining", () => {
  const fastSteps = extractWorkflowSteps(fs.readFileSync(path.join(WORKFLOWS_DIR, "ci-node-fast.yml"), "utf8"));
  const weeklySteps = extractWorkflowSteps(fs.readFileSync(path.join(WORKFLOWS_DIR, "security-weekly.yml"), "utf8"));
  const pyGateRun = fastSteps.find((s) => s.id === "python_requirements_gate").run;
  const fastSummaryRun = fastSteps.find((s) => s.id === "step_summary").run;
  const weeklySummaryRun = weeklySteps.find((s) => s.id === "step_summary").run;

  const h1 = "a".repeat(64);
  const h2 = "0123456789abcdef".repeat(4);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pudu-ci-pyreq-"));
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "pudu-ci-pyreq-out-"));
  try {
    fs.mkdirSync(path.join(tmp, "py & ml"), { recursive: true });
    fs.writeFileSync(
      path.join(tmp, "py & ml", "requirements.txt"),
      [
        "# Pinned requirements with comments and continuations",
        "",
        `numpy==2.5.5 \\`,
        `    --hash=sha256:${h1} \\`,
        `    --hash=sha256:${h2} # inline comment`,
        `typing_extensions[dev,lint]==1!4.16.0rc1.post1.dev0; python_version < "3.13" --hash=sha256:${h1}`,
      ].join("\r\n") + "\r\n"
    );
    fs.writeFileSync(path.join(tmp, "req-extra.txt"), `scipy==1.18.1 --hash=sha256:${h2}\n`);
    fs.writeFileSync(path.join(outside, "escape.txt"), `numpy==2.5.5 --hash=sha256:${h1}\n`);
    fs.symlinkSync(outside, path.join(tmp, "linked_dir"));

    // Valid CRLF + dedup ("file, ./file") + newline multi-file
    const ghOutOk = path.join(tmp, "out-ok.txt");
    const rOk = runBashScript(pyGateRun, {
      cwd: tmp,
      env: {
        GITHUB_WORKSPACE: tmp,
        GITHUB_OUTPUT: ghOutOk,
        PYTHON_REQUIREMENTS: "py & ml/requirements.txt, ./py & ml/requirements.txt\nreq-extra.txt\n",
      },
    });
    assert.equal(rOk.status, 0, rOk.stderr);
    const outOk = parseGithubOutput(ghOutOk);
    assert.deepEqual(outOk, {
      files_checked: "2",
      packages_checked: "3",
      hashes_checked: "4",
      violations_count: "0",
    });

    // Chain into both ci-node-fast.yml and security-weekly.yml step_summary
    const sumFast = path.join(tmp, "sum-fast.md");
    const rSumFast = runBashScript(fastSummaryRun, {
      cwd: tmp,
      env: {
        GITHUB_STEP_SUMMARY: sumFast,
        JOB_STATUS: "success",
        CHECKOUT_OUTCOME: "success",
        SETUP_NODE_OUTCOME: "success",
        GITLEAKS_OUTCOME: "success",
        MERMAID_LINT_OUTCOME: "skipped",
        SPDX_GATE_OUTCOME: "success",
        PYTHON_REQ_OUTCOME: "success",
        INSTALL_DEPS_OUTCOME: "skipped",
        UNIT_TESTS_NPM_OUTCOME: "skipped",
        UNIT_TESTS_NODE_OUTCOME: "success",
        DOCS_ONLY: "false",
        RUN_UNIT_TESTS: "true",
        INSTALL_DEPS_ENABLED: "false",
        HAS_MERMAID: "false",
        HAS_PYTHON_REQ: "true",
        HAS_NODE_TEST_FILES: "true",
        PYREQ_FILES_CHECKED: outOk.files_checked,
        PYREQ_PACKAGES_CHECKED: outOk.packages_checked,
        PYREQ_HASHES_CHECKED: outOk.hashes_checked,
        PYREQ_VIOLATIONS_COUNT: outOk.violations_count,
      },
    });
    assert.equal(rSumFast.status, 0, rSumFast.stderr);
    assert.ok(
      fs.readFileSync(sumFast, "utf8").includes(
        "| **Python Requirements** | ✅ PASS | files: `2`, packages: `3`, hashes: `4`, violations: `0` |"
      )
    );

    const sumWeekly = path.join(tmp, "sum-weekly.md");
    const runWeeklySummary = (summaryPath, overrides = {}) =>
      runBashScript(weeklySummaryRun, {
        cwd: tmp,
        env: {
          GITHUB_STEP_SUMMARY: summaryPath,
          JOB_STATUS: "success",
          CHECKOUT_OUTCOME: "success",
          SETUP_NODE_OUTCOME: "success",
          GITLEAKS_OUTCOME: "success",
          TRIVY_OUTCOME: "success",
          SPDX_GATE_OUTCOME: "success",
          PYTHON_REQ_OUTCOME: "success",
          NPM_AUDIT_OUTCOME: "skipped",
          RUN_GITLEAKS: "true",
          RUN_TRIVY: "true",
          HAS_LOCKFILES: "true",
          HAS_PYTHON_REQ: "true",
          RUN_NPM_AUDIT: "false",
          PYREQ_FILES_CHECKED: outOk.files_checked,
          PYREQ_PACKAGES_CHECKED: outOk.packages_checked,
          PYREQ_HASHES_CHECKED: outOk.hashes_checked,
          PYREQ_VIOLATIONS_COUNT: outOk.violations_count,
          ...overrides,
        },
      });
    const rSumWeekly = runWeeklySummary(sumWeekly);
    assert.equal(rSumWeekly.status, 0, rSumWeekly.stderr);
    assert.ok(
      fs.readFileSync(sumWeekly, "utf8").includes(
        "| **Python Requirements** | ✅ PASS | files: `2`, packages: `3`, hashes: `4`, violations: `0` |"
      )
    );

    // Negative & S6 checks for security-weekly.yml step_summary
    const sumWeeklyFail = path.join(tmp, "sum-weekly-fail.md");
    const rWeeklyFail = runWeeklySummary(sumWeeklyFail, {
      JOB_STATUS: "failure",
      CHECKOUT_OUTCOME: "failure",
      PYTHON_REQ_OUTCOME: "failure",
      PYREQ_FILES_CHECKED: "",
      PYREQ_PACKAGES_CHECKED: "",
      PYREQ_HASHES_CHECKED: "",
      PYREQ_VIOLATIONS_COUNT: "",
      GITLEAKS_OUTCOME: "success\n| **Injected** | ✅ PASS |",
    });
    assert.equal(rWeeklyFail.status, 0);
    const mdWeeklyFail = fs.readFileSync(sumWeeklyFail, "utf8");
    assert.ok(mdWeeklyFail.includes("Pre-gate setup issue"));
    assert.ok(mdWeeklyFail.includes("Failed before scan (N/A)"));
    assert.ok(!mdWeeklyFail.includes("Injected"));
    assert.ok(mdWeeklyFail.includes("⚪ UNKNOWN"));

    const rWeeklyEmpty = runWeeklySummary("");
    assert.equal(rWeeklyEmpty.status, 0);
    assert.match(rWeeklyEmpty.stdout, /::warning::GITHUB_STEP_SUMMARY is not set/);

    const extSentinel = path.join(outside, "sentinel.txt");
    fs.writeFileSync(extSentinel, "KEEP\n");
    const symOut = path.join(tmp, "sym-out.txt");
    fs.symlinkSync(extSentinel, symOut);
    const danglingOut = path.join(tmp, "dangling-out.txt");
    fs.symlinkSync(path.join(outside, "never.txt"), danglingOut);
    const dirOut = path.join(tmp, "dir-out");
    fs.mkdirSync(dirOut);
    for (const badTarget of [symOut, danglingOut, dirOut]) {
      assert.equal(runWeeklySummary(badTarget).status, 2);
      const rPyBadOut = runBashScript(pyGateRun, {
        cwd: tmp,
        env: { GITHUB_WORKSPACE: tmp, GITHUB_OUTPUT: badTarget, PYTHON_REQUIREMENTS: "req-extra.txt" },
      });
      assert.equal(rPyBadOut.status, 2, `Expected exit 2 for bad GITHUB_OUTPUT target: ${badTarget}`);
    }
    assert.equal(fs.readFileSync(extSentinel, "utf8"), "KEEP\n");
    assert.equal(fs.existsSync(path.join(outside, "never.txt")), false);

    // Negative policy rejections (exit 1), including pip parser differentials
    const badReqCases = [
      { name: "missing-hash", body: "numpy==2.5.5\n", reason: "missing_sha256_hash" },
      { name: "gte-pin", body: `numpy>=2.5.5 --hash=sha256:${h1}\n`, reason: "not_exact_pin" },
      { name: "wildcard-pin", body: `numpy==2.5.* --hash=sha256:${h1}\n`, reason: "not_exact_pin" },
      { name: "weak-md5-hash", body: `numpy==2.5.5 --hash=md5:${"a".repeat(32)}\n`, reason: "invalid_hash_or_option" },
      { name: "weak-sha1-hash", body: `numpy==2.5.5 --hash=sha1:${"a".repeat(40)}\n`, reason: "invalid_hash_or_option" },
      { name: "short-sha256", body: "numpy==2.5.5 --hash=sha256:abcd\n", reason: "invalid_hash_or_option" },
      { name: "extra-index-url", body: "--extra-index-url https://evil.example/simple\n", reason: "forbidden_flag:--extra-index-url" },
      { name: "index-url", body: "--index-url https://evil.example/simple\n", reason: "forbidden_flag:--index-url" },
      { name: "short-index-url", body: "-i https://evil.example/simple\n", reason: "forbidden_flag:-i" },
      { name: "find-links", body: "--find-links ./wheels\n", reason: "forbidden_flag:--find-links" },
      { name: "short-find-links", body: "-f ./wheels\n", reason: "forbidden_flag:-f" },
      { name: "trusted-host", body: "--trusted-host evil.example\n", reason: "forbidden_flag:--trusted-host" },
      { name: "editable-short", body: "-e .\n", reason: "forbidden_flag:-e" },
      { name: "editable-long", body: "--editable git+https://example.com/repo.git\n", reason: "forbidden_flag:--editable" },
      { name: "nested-req", body: "-r other.txt\n", reason: "forbidden_flag:-r" },
      { name: "constraint-file", body: "-c constraints.txt\n", reason: "forbidden_flag:-c" },
      { name: "inline-forbidden-after-hash", body: `numpy==2.5.5 --hash=sha256:${h1} --extra-index-url https://evil.example/simple\n`, reason: "forbidden_flag:--extra-index-url" },
      { name: "direct-url", body: `https://evil.example/pkg-1.0.0.whl --hash=sha256:${h1}\n`, reason: "forbidden_unpinned_source" },
      { name: "pep508-at-url", body: `pkg @ https://evil.example/pkg.whl --hash=sha256:${h1}\n`, reason: "forbidden_unpinned_source" },
      { name: "git-vcs", body: `git+https://evil.example/pkg.git@main --hash=sha256:${h1}\n`, reason: "forbidden_unpinned_source" },
      { name: "local-path", body: `./local-pkg --hash=sha256:${h1}\n`, reason: "forbidden_unpinned_source" },
      { name: "empty-comments-only", body: "# only comments\n\n", reason: "empty_requirements_file" },
      { name: "dangling-cont", body: "numpy==2.5.5 \\\n", reason: "dangling_line_continuation" },
      { name: "bare-cr-comment-smuggle", body: `# ok\r--extra-index-url https://evil.example/simple\nnumpy==2.5.5 --hash=sha256:${h1}\n`, reason: "unsafe_control_or_bidi_char" },
      { name: "bare-cr-inline-smuggle", body: `numpy==2.5.5 --hash=sha256:${h1} # ok\r-e .\n`, reason: "unsafe_control_or_bidi_char" },
      { name: "unicode-nel-smuggle", body: `# ok\u0085--extra-index-url https://evil.example/simple\nnumpy==2.5.5 --hash=sha256:${h1}\n`, reason: "unsafe_control_or_bidi_char" },
      { name: "unicode-ls-smuggle", body: `# ok\u2028-e .\nnumpy==2.5.5 --hash=sha256:${h1}\n`, reason: "unsafe_control_or_bidi_char" },
      { name: "unicode-ps-smuggle", body: `# ok\u2029-r evil.txt\nnumpy==2.5.5 --hash=sha256:${h1}\n`, reason: "unsafe_control_or_bidi_char" },
      { name: "comment-backslash-cont", body: `# note \\\nnumpy==2.5.5 --hash=sha256:${h1}\n`, reason: "ambiguous_comment_continuation" },
      { name: "inline-comment-trailing-backslash", body: `numpy==2.5.5 --hash=sha256:${h1} # note \\\nscipy==1.18.1 --hash=sha256:${h2}\n`, reason: "ambiguous_inline_comment_continuation" },
      { name: "backslash-before-inline-comment", body: `numpy==2.5.5 \\ # note\n--hash=sha256:${h1}\n`, reason: "ambiguous_inline_comment_continuation" },
      { name: "trailing-space-after-backslash", body: `numpy==2.5.5 \\ \n--hash=sha256:${h1}\n`, reason: "ambiguous_trailing_space_continuation" },
      { name: "no-space-before-backslash-glues-tokens", body: `numpy==2.5.5\\\n--hash=sha256:${h1}\n`, reason: "not_exact_pin" },
      { name: "comment-inside-continuation", body: `numpy==2.5.5 \\\n# mid comment\n--hash=sha256:${h1}\n`, reason: "comment_inside_continuation" },
      { name: "unclosed-quote", body: `numpy==2.5.5; python_version < "3.13 --hash=sha256:${h1}\n`, reason: "unclosed_quote" },
      { name: "pep263-unicode-escape", body: `# coding: unicode_escape\n# \\n--extra-index-url https://evil.example/simple\\nevil-pkg==1.0.0 --hash=sha256:${h2}\nnumpy==2.5.5 --hash=sha256:${h1}\n`, reason: "forbidden_encoding_cookie" },
      { name: "pep263-raw-unicode-escape", body: `# -*- coding: raw_unicode_escape -*-\n# \\n-e .\nnumpy==2.5.5 --hash=sha256:${h1}\n`, reason: "forbidden_encoding_cookie" },
      { name: "pep263-utf7-line1", body: `# coding: utf-7\n# +AAo---extra-index-url https://evil.example/simple+AAo-evil-pkg==1.0.0 --hash=sha256:${h2}\nnumpy==2.5.5 --hash=sha256:${h1}\n`, reason: "forbidden_encoding_cookie" },
      { name: "pep263-latin1-line2", body: `# normal header\n# vim: set fileencoding=latin-1 :\nnumpy==2.5.5 --hash=sha256:${h1}\n`, reason: "forbidden_encoding_cookie" },
      { name: "pep263-leading-space-line2", body: `\n  # coding=utf-7\nnumpy==2.5.5 --hash=sha256:${h1}\n`, reason: "forbidden_encoding_cookie" },
      { name: "utf8-bom", body: Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(`numpy==2.5.5 --hash=sha256:${h1}\n`)]), reason: "forbidden_bom" },
      { name: "utf16le-bom", body: Buffer.from([0xff, 0xfe, 0x6e, 0x00, 0x0a, 0x00]), reason: "forbidden_bom" },
      { name: "utf32be-bom", body: Buffer.from([0x00, 0x00, 0xfe, 0xff, 0x00, 0x00, 0x00, 0x0a]), reason: "forbidden_bom" },
      { name: "invalid-utf8-0x85", body: Buffer.concat([Buffer.from([0x23, 0x20, 0x85, 0x0a]), Buffer.from(`numpy==2.5.5 --hash=sha256:${h1}\n`)]), reason: "invalid_utf8_encoding" },
      { name: "unicode-nbsp", body: `numpy==2.5.5\u00A0--hash=sha256:${h1}\n`, reason: "unsafe_control_or_bidi_char" },
      { name: "tab-before-hash", body: `numpy==2.5.5\t--hash=sha256:${h1}\n`, reason: "not_exact_pin" },
      { name: "tab-between-hashes", body: `numpy==2.5.5 --hash=sha256:${h1}\t--hash=sha256:${h2}\n`, reason: "invalid_hash_or_option" },
      { name: "quoted-dash-in-marker", body: `numpy==2.5.5; python_version == "3.12 -r evil.txt" --hash=sha256:${h1}\n`, reason: "invalid_env_marker" },
    ];
    for (const tc of badReqCases) {
      const fname = `bad-${tc.name}.txt`;
      fs.writeFileSync(path.join(tmp, fname), tc.body);
      const ghOutBad = path.join(tmp, `out-${tc.name}.txt`);
      const res = runBashScript(pyGateRun, {
        cwd: tmp,
        env: { GITHUB_WORKSPACE: tmp, GITHUB_OUTPUT: ghOutBad, PYTHON_REQUIREMENTS: fname },
      });
      assert.equal(res.status, 1, `Expected exit 1 for ${tc.name}, got ${res.status}`);
      assert.ok(res.stderr.includes(tc.reason), `Expected ${tc.reason} for ${tc.name}: ${res.stderr}`);
      const vCount = Number(parseGithubOutput(ghOutBad).violations_count);
      assert.ok(Number.isInteger(vCount) && vCount >= 1, `Expected >= 1 violation recorded in GITHUB_OUTPUT for ${tc.name}, got ${vCount}`);
    }

    // Canonical GITHUB_WORKSPACE confinement even when cwd differs from GITHUB_WORKSPACE
    const ghOutCwd = path.join(tmp, "out-cwd-diff.txt");
    const rCwdDiff = runBashScript(pyGateRun, {
      cwd: outside,
      env: { GITHUB_WORKSPACE: tmp, GITHUB_OUTPUT: ghOutCwd, PYTHON_REQUIREMENTS: "req-extra.txt" },
    });
    assert.equal(rCwdDiff.status, 0, rCwdDiff.stderr);
    assert.deepEqual(parseGithubOutput(ghOutCwd), {
      files_checked: "1",
      packages_checked: "1",
      hashes_checked: "1",
      violations_count: "0",
    });

    // S6 confinement rejections (exit 2)
    for (const badPath of ["linked_dir/escape.txt", "../escape.txt", "/etc/passwd", "--flag", " , "]) {
      const rConf = runBashScript(pyGateRun, {
        cwd: tmp,
        env: { GITHUB_WORKSPACE: tmp, PYTHON_REQUIREMENTS: badPath },
      });
      assert.equal(rConf.status, 2, `Expected exit 2 for unsafe python-requirements path: ${badPath}`);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test("security-weekly.yml and ci-node-full.yml preserve blocking Trivy gate, SHA-256 pin, and unfixed CVE summary visibility", () => {
  const weeklySteps = extractWorkflowSteps(fs.readFileSync(path.join(WORKFLOWS_DIR, "security-weekly.yml"), "utf8"));
  const fullSteps = extractWorkflowSteps(fs.readFileSync(path.join(WORKFLOWS_DIR, "ci-node-full.yml"), "utf8"));
  const weeklyTrivy = weeklySteps.find((s) => s.id === "trivy_scan");
  const fullTrivy = fullSteps.find((s) => s.id === "trivy_scan");
  assert.ok(weeklyTrivy && weeklyTrivy.run, "security-weekly.yml missing trivy_scan");
  assert.ok(fullTrivy && fullTrivy.run, "ci-node-full.yml missing trivy_scan");
  const extractCore = (txt) => txt.slice(txt.indexOf('TARBALL='), txt.indexOf('} >> "${GITHUB_STEP_SUMMARY}"\nfi\n') + 33);
  assert.equal(extractCore(weeklyTrivy.run), extractCore(fullTrivy.run), "shared Trivy core in security-weekly.yml and ci-node-full.yml must match byte-for-byte");

  const run = weeklyTrivy.run;
  assert.ok(run.includes('--scanners vuln,secret --severity "${TRIVY_SEVERITY}" --exit-code 1 --ignore-unfixed .'));
  assert.ok(run.includes('--scanners vuln --severity "HIGH,CRITICAL" --exit-code 0 --format json --output "${UNFIXED_REPORT}" .'));
  assert.ok(run.includes("Trivy Unfixed Vulnerabilities Visibility (Informational)"));
  assert.ok(run.includes('[ -L "${GITHUB_STEP_SUMMARY}" ]'));
  assert.ok(run.includes('exit "${TRIVY_GATE_RC}"'));

  // Execute real post-download trivy_scan logic offline with a synthetic stub trivy binary
  const marker = '"${TMP_DIR}/trivy" --version\n';
  const splitIdx = run.indexOf(marker);
  assert.ok(splitIdx > 0, "Expected trivy --version marker in trivy_scan");
  const preHeader = run.slice(0, run.indexOf('TMP_DIR="$(mktemp -d)"'));
  const postDownload = run.slice(splitIdx + marker.length);
  const harnessScript = `${preHeader}TMP_DIR="${"${STUB_TMP_DIR}"}"\n${postDownload}`;

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pudu-ci-trivy-"));
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "pudu-ci-trivy-out-"));
  try {
    const stubBin = path.join(tmp, "trivy");
    fs.writeFileSync(
      stubBin,
      [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        'if [[ "$*" == *"--ignore-unfixed"* ]]; then',
        '  exit "${STUB_GATE_RC:-0}"',
        "fi",
        'if [ "${STUB_INFO_RC:-0}" -ne 0 ]; then',
        '  exit "${STUB_INFO_RC}"',
        "fi",
        'out=""',
        'while [ "$#" -gt 0 ]; do',
        '  if [ "$1" = "--output" ]; then out="$2"; shift 2; else shift; fi',
        "done",
        'cp "${STUB_JSON}" "${out}"',
        "exit 0",
      ].join("\n") + "\n",
      { mode: 0o700 }
    );

    const runTrivyStub = (overrides = {}) =>
      runBashScript(harnessScript, {
        cwd: tmp,
        env: {
          STUB_TMP_DIR: tmp,
          TRIVY_SHA256,
          TRIVY_SEVERITY: "HIGH,CRITICAL",
          STUB_GATE_RC: "0",
          STUB_INFO_RC: "0",
          ...overrides,
        },
      });

    // 1. gate=0, info=0 with 1 CRITICAL unfixed, 2 HIGH unfixed, 1 HIGH fixed, 1 MEDIUM unfixed -> 3 total (1 CRIT, 2 HIGH)
    const sample = path.join(tmp, "sample.json");
    fs.writeFileSync(
      sample,
      JSON.stringify({
        Results: [
          {
            Target: "package-lock.json",
            Vulnerabilities: [
              { VulnerabilityID: "CVE-2026-0001", Severity: "CRITICAL", FixedVersion: "" },
              { VulnerabilityID: "CVE-2026-0002", Severity: "HIGH" },
              { VulnerabilityID: "CVE-2026-0003", Severity: "HIGH", FixedVersion: null },
              { VulnerabilityID: "CVE-2026-0004", Severity: "HIGH", FixedVersion: "1.2.3" },
              { VulnerabilityID: "CVE-2026-0005", Severity: "MEDIUM", FixedVersion: "" },
            ],
          },
        ],
      })
    );
    const sumPass = path.join(tmp, "sum-pass.md");
    const rPass = runTrivyStub({ STUB_JSON: sample, GITHUB_STEP_SUMMARY: sumPass });
    assert.equal(rPass.status, 0, rPass.stderr);
    const mdPass = fs.readFileSync(sumPass, "utf8");
    assert.ok(mdPass.includes("| **Unfixed `CRITICAL`** | `1` |"));
    assert.ok(mdPass.includes("| **Unfixed `HIGH`** | `2` |"));
    assert.ok(mdPass.includes("| **Unfixed Total (`HIGH,CRITICAL`)** | `3` | Blocking gate (`HIGH,CRITICAL`): `PASS` |"));

    // 2. gate=1, info=0 -> preserves exit 1 AND still writes unfixed summary
    const sumFail = path.join(tmp, "sum-fail.md");
    const rFail = runTrivyStub({ STUB_JSON: sample, STUB_GATE_RC: "1", GITHUB_STEP_SUMMARY: sumFail });
    assert.equal(rFail.status, 1);
    assert.ok(fs.readFileSync(sumFail, "utf8").includes("Blocking gate (`HIGH,CRITICAL`): `FAIL (exit 1)`"));

    // 3. gate=0, info=1 -> exit 0, emits warning, writes N/A
    const sumInfoFail = path.join(tmp, "sum-info-fail.md");
    const rInfoFail = runTrivyStub({ STUB_JSON: sample, STUB_INFO_RC: "1", GITHUB_STEP_SUMMARY: sumInfoFail });
    assert.equal(rInfoFail.status, 0);
    assert.match(rInfoFail.stdout, /::warning::Trivy informational unfixed scan failed/);
    assert.ok(fs.readFileSync(sumInfoFail, "utf8").includes("| **Unfixed Total (`HIGH,CRITICAL`)** | `N/A` |"));

    // 4. Empty/null JSON structures -> 0 0 0 cleanly
    for (const [idx, body] of ["{}", '{"Results":null}', '{"Results":[]}', '{"Results":[{"Vulnerabilities":null}]}'].entries()) {
      const p = path.join(tmp, `empty-${idx}.json`);
      const s = path.join(tmp, `sum-empty-${idx}.md`);
      fs.writeFileSync(p, body);
      const rE = runTrivyStub({ STUB_JSON: p, GITHUB_STEP_SUMMARY: s });
      assert.equal(rE.status, 0, rE.stderr);
      assert.ok(fs.readFileSync(s, "utf8").includes("| **Unfixed Total (`HIGH,CRITICAL`)** | `0` |"));
    }

    // 5. Invalid TRIVY_SEVERITY -> exit 2
    assert.equal(runTrivyStub({ STUB_JSON: sample, TRIVY_SEVERITY: "HIGH;rm -rf /" }).status, 2);

    // 6. Symlink GITHUB_STEP_SUMMARY -> fail-closed exit 2 (external sentinel untouched)
    const extTarget = path.join(outside, "trivy-sentinel.txt");
    fs.writeFileSync(extTarget, "INTACT\n");
    const symSummary = path.join(tmp, "sym-trivy-sum.md");
    fs.symlinkSync(extTarget, symSummary);
    assert.equal(runTrivyStub({ STUB_JSON: sample, GITHUB_STEP_SUMMARY: symSummary }).status, 2);
    assert.equal(fs.readFileSync(extTarget, "utf8"), "INTACT\n");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test("security-weekly.yml opt-in gitleaks-sarif-out & trivy-sarif-out enforce S1 allowlist, 0600, S6 confinement & fail-closed exit 2", () => {
  const steps = extractWorkflowSteps(fs.readFileSync(path.join(WORKFLOWS_DIR, "security-weekly.yml"), "utf8"));
  const glRun = steps.find((s) => s.id === "gitleaks").run, trRun = steps.find((s) => s.id === "trivy_scan").run, sumRun = steps.find((s) => s.id === "step_summary").run;
  const mkHarness = (run, marker) => `${run.slice(0, run.indexOf('TMP_DIR="$(mktemp -d)"'))}TMP_DIR="\${STUB_TMP_DIR}"\nTMP_OUT=""\ntrap 'rm -rf -- ${"${TMP_OUT:+\"${TMP_OUT}\"}"}' EXIT\n${run.slice(run.indexOf(marker) + marker.length)}`;
  const glHarness = mkHarness(glRun, '"${TMP_DIR}/gitleaks" version\n'), trHarness = mkHarness(trRun, '"${TMP_DIR}/trivy" --version\n');

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pudu-ci-sarif-")), outside = fs.mkdtempSync(path.join(os.tmpdir(), "pudu-ci-sarif-out-"));
  try {
    const fakeTok = ["ghp", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"].join("_");
    const rawSarifFile = path.join(tmp, "stub.sarif"), emptySarifFile = path.join(tmp, "null-res.sarif"), badSarifFile = path.join(tmp, "bad.sarif");
    fs.writeFileSync(rawSarifFile, JSON.stringify({
      version: "2.1.0",
      runs: [{ tool: { driver: { name: "StubTool", version: "1.0" } }, artifacts: [{ contents: { text: fakeTok } }], results: [{ ruleId: "github-pat", message: { text: `leaked ${fakeTok}` }, properties: { author: "a@b", secret: fakeTok }, partialFingerprints: { primaryLocationLineHash: "abc123", commitSha: "deadbeef", email: "x@y" }, suppressions: [{ kind: "inSource", status: "accepted", properties: { expires: "2027-01-20" } }], locations: [{ message: { text: fakeTok }, physicalLocation: { artifactLocation: { uri: "sample.env" }, region: { startLine: 1, snippet: { text: `TOKEN=${fakeTok}` } }, contextRegion: { snippet: { text: fakeTok } } } }] }] }],
    }), { mode: 0o600 });
    fs.writeFileSync(emptySarifFile, JSON.stringify({ version: "2.1.0", runs: [{ tool: { driver: { name: "StubTool" } }, results: null }] }), { mode: 0o600 });
    fs.writeFileSync(badSarifFile, JSON.stringify({ version: "2.0.0", runs: [] }), { mode: 0o600 });
    fs.writeFileSync(path.join(tmp, "gitleaks"), `#!/usr/bin/env bash\nset -euo pipefail\nout=""\nwhile [ "$#" -gt 0 ]; do if [ "$1" = "--report-path" ]; then out="$2"; shift 2; else shift; fi; done\nif [ -n "\${out}" ]; then cp "\${STUB_SARIF}" "\${out}"; fi\nexit "\${STUB_GL_RC:-0}"\n`, { mode: 0o700 });
    fs.writeFileSync(path.join(tmp, "trivy"), `#!/usr/bin/env bash\nset -euo pipefail\nif [[ "$*" == *"--format sarif"* ]]; then\n  out=""; while [ "$#" -gt 0 ]; do if [ "$1" = "--output" ]; then out="$2"; shift 2; else shift; fi; done\n  if [ "\${STUB_SARIF_RC:-0}" -eq 0 ]; then cp "\${STUB_SARIF}" "\${out}"; fi\n  exit "\${STUB_SARIF_RC:-0}"\nfi\nif [[ "$*" == *"--ignore-unfixed"* ]]; then exit "\${STUB_GATE_RC:-0}"; fi\nout=""; while [ "$#" -gt 0 ]; do if [ "$1" = "--output" ]; then out="$2"; shift 2; else shift; fi; done\nprintf '{"Results":[]}\\n' > "\${out}"\nexit 0\n`, { mode: 0o700 });

    // 1) Default "" (and unset env) writes 0 SARIF files & preserves exit codes
    assert.equal(runBashScript(glHarness, { cwd: tmp, env: { GITHUB_WORKSPACE: tmp, STUB_TMP_DIR: tmp, GITLEAKS_SHA256 } }).status, 0);
    assert.equal(runBashScript(trHarness, { cwd: tmp, env: { GITHUB_WORKSPACE: tmp, STUB_TMP_DIR: tmp, TRIVY_SHA256, TRIVY_SEVERITY: "HIGH,CRITICAL" } }).status, 0);
    assert.equal(fs.existsSync(path.join(tmp, "reports")), false);

    // 2) Opt-in SARIF: 0600, strict S1 allowlist (0 contextRegion/snippet/properties/artifacts/commitSha), preserves exit 0 & 1
    const sumFile = path.join(tmp, "summary.md");
    assert.equal(runBashScript(glHarness, { cwd: tmp, env: { GITHUB_WORKSPACE: tmp, GITHUB_STEP_SUMMARY: sumFile, STUB_TMP_DIR: tmp, STUB_SARIF: rawSarifFile, STUB_GL_RC: "1", GITLEAKS_SHA256, GITLEAKS_SARIF_OUT: "reports/gl.sarif" } }).status, 1);
    assert.equal(runBashScript(glHarness, { cwd: tmp, env: { GITHUB_WORKSPACE: tmp, STUB_TMP_DIR: tmp, STUB_SARIF: emptySarifFile, STUB_GL_RC: "0", GITLEAKS_SHA256, GITLEAKS_SARIF_OUT: "reports/gl0.sarif" } }).status, 0);
    assert.equal(runBashScript(trHarness, { cwd: tmp, env: { GITHUB_WORKSPACE: tmp, GITHUB_STEP_SUMMARY: sumFile, STUB_TMP_DIR: tmp, STUB_SARIF: rawSarifFile, STUB_GATE_RC: "1", TRIVY_SHA256, TRIVY_SEVERITY: "HIGH,CRITICAL", TRIVY_SARIF_OUT: "reports/trivy.sarif" } }).status, 1);
    for (const rel of ["reports/gl.sarif", "reports/trivy.sarif"]) {
      const p = path.join(tmp, rel), raw = fs.readFileSync(p, "utf8"), doc = JSON.parse(raw);
      assert.equal(fs.lstatSync(p).mode & 0o777, 0o600);
      assert.ok(!raw.includes(fakeTok) && !raw.includes("contextRegion") && !raw.includes("snippet") && !raw.includes("artifacts") && !raw.includes("commitSha"));
      assert.equal(doc.runs[0].results[0].message.text, "[redacted]");
      assert.equal(doc.runs[0].results[0].partialFingerprints.primaryLocationLineHash, "abc123");
      assert.equal(doc.runs[0].results[0].suppressions[0].properties.expires, "2027-01-20");
    }
    assert.ok(fs.readFileSync(sumFile, "utf8").includes("Gitleaks Sanitized SARIF") && fs.readFileSync(sumFile, "utf8").includes("Trivy Sanitized SARIF"));

    // 3) Fail-closed exit 2: corrupt SARIF, Trivy SARIF rc=1 (gate=0 -> 2; gate=1 -> 1), symlink GITHUB_STEP_SUMMARY, S6 bad paths
    assert.equal(runBashScript(glHarness, { cwd: tmp, env: { GITHUB_WORKSPACE: tmp, STUB_TMP_DIR: tmp, STUB_SARIF: badSarifFile, GITLEAKS_SHA256, GITLEAKS_SARIF_OUT: "reports/bad-gl.sarif" } }).status, 2);
    assert.equal(fs.existsSync(path.join(tmp, "reports", "bad-gl.sarif")), false);
    assert.equal(runBashScript(trHarness, { cwd: tmp, env: { GITHUB_WORKSPACE: tmp, STUB_TMP_DIR: tmp, STUB_SARIF: badSarifFile, TRIVY_SHA256, TRIVY_SEVERITY: "HIGH,CRITICAL", TRIVY_SARIF_OUT: "reports/bad-tr.sarif" } }).status, 2);
    assert.equal(runBashScript(trHarness, { cwd: tmp, env: { GITHUB_WORKSPACE: tmp, STUB_TMP_DIR: tmp, STUB_SARIF_RC: "1", STUB_GATE_RC: "0", TRIVY_SHA256, TRIVY_SEVERITY: "HIGH,CRITICAL", TRIVY_SARIF_OUT: "reports/fail-tr.sarif" } }).status, 2);
    assert.equal(runBashScript(trHarness, { cwd: tmp, env: { GITHUB_WORKSPACE: tmp, STUB_TMP_DIR: tmp, STUB_SARIF_RC: "1", STUB_GATE_RC: "1", TRIVY_SHA256, TRIVY_SEVERITY: "HIGH,CRITICAL", TRIVY_SARIF_OUT: "reports/fail-tr2.sarif" } }).status, 1);

    const extTarget = path.join(outside, "gl-sentinel.txt"); fs.writeFileSync(extTarget, "INTACT\n");
    const symSum = path.join(tmp, "sym-gl-sum.md"); fs.symlinkSync(extTarget, symSum);
    assert.equal(runBashScript(glHarness, { cwd: tmp, env: { GITHUB_WORKSPACE: tmp, GITHUB_STEP_SUMMARY: symSum, STUB_TMP_DIR: tmp, STUB_SARIF: emptySarifFile, GITLEAKS_SHA256, GITLEAKS_SARIF_OUT: "reports/gl-sym.sarif" } }).status, 2);
    assert.equal(fs.readFileSync(extTarget, "utf8"), "INTACT\n");

    fs.symlinkSync(outside, path.join(tmp, "linked_dir")); fs.mkdirSync(path.join(tmp, "dir_target")); fs.writeFileSync(path.join(tmp, "reg_file"), "x");
    for (const bad of ["../escape.sarif", "/tmp/abs.sarif", "linked_dir/out.sarif", "dir_target", "reg_file/out.sarif", "reports/", "-flag.sarif", "a//b.sarif", ".", ".git/config"]) {
      assert.equal(runBashScript(glHarness, { cwd: tmp, env: { GITHUB_WORKSPACE: tmp, STUB_TMP_DIR: tmp, GITLEAKS_SHA256, GITLEAKS_SARIF_OUT: bad } }).status, 2, `gl bad: ${bad}`);
      assert.equal(runBashScript(trHarness, { cwd: tmp, env: { GITHUB_WORKSPACE: tmp, STUB_TMP_DIR: tmp, TRIVY_SHA256, TRIVY_SEVERITY: "HIGH,CRITICAL", TRIVY_SARIF_OUT: bad } }).status, 2, `tr bad: ${bad}`);
    }

    // 4) step_summary renders opt-in SARIF labels without exposing raw paths
    const sum2 = path.join(tmp, "summary2.md");
    assert.equal(runBashScript(sumRun, { cwd: tmp, env: { GITHUB_STEP_SUMMARY: sum2, JOB_STATUS: "success", CHECKOUT_OUTCOME: "success", SETUP_NODE_OUTCOME: "skipped", GITLEAKS_OUTCOME: "success", TRIVY_OUTCOME: "success", SPDX_GATE_OUTCOME: "skipped", PYTHON_REQ_OUTCOME: "skipped", NPM_AUDIT_OUTCOME: "skipped", RUN_GITLEAKS: "true", RUN_TRIVY: "true", HAS_GITLEAKS_SARIF: "true", HAS_TRIVY_SARIF: "true", HAS_LOCKFILES: "false", HAS_PYTHON_REQ: "false", RUN_NPM_AUDIT: "false" } }).status, 0);
    const md2 = fs.readFileSync(sum2, "utf8");
    assert.ok(md2.includes("sanitized SARIF") && !md2.includes("reports/gl.sarif"));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test("workflow security hardening: least-privilege permissions, safe triggers, bounded timeouts, HTTPS-only curl, and dynamic leak-pattern check", () => {
  const writePermRe = /^\s*(?:permissions:\s*['"]?write-all['"]?|[a-z0-9-]+:\s*['"]?write['"]?(?:\s|$|#)|permissions:\s*\{[^}]*\bwrite\b)/im;
  const riskyTriggerRe = /^\s*(?:pull_request_target|workflow_run)\s*:/m;
  for (const wf of EXPECTED_WORKFLOWS) {
    const content = fs.readFileSync(path.join(WORKFLOWS_DIR, wf), "utf8");
    assert.ok(!writePermRe.test(content), `${wf} must not request write permissions`);
    assert.ok(!riskyTriggerRe.test(content), `${wf} must not use pull_request_target or workflow_run`);
    const jobsSec = content.slice(content.search(/^jobs:\s*$/m));
    const jobCount = [...jobsSec.matchAll(/^  [A-Za-z0-9_-]+:\s*$/gm)].length;
    const timeouts = [...jobsSec.matchAll(/^\s*timeout-minutes:\s*(\d+)\s*$/gm)].map((m) => Number(m[1]));
    assert.equal(timeouts.length, jobCount, `${wf} every job must declare timeout-minutes`);
    assert.ok(timeouts.length >= 1 && timeouts.every((t) => t >= 1 && t <= 60), `${wf} timeout-minutes must be in 1..60`);
    for (const step of extractWorkflowSteps(content)) {
      if (!step.run) continue;
      for (const line of step.run.replace(/\\\r?\n/g, " ").split(/\r?\n/)) {
        if (line.trim().startsWith("#")) continue;
        if (/(?:^|[\s;&|(`])(?:\/[\w/.-]+\/)?curl\s+/.test(line)) {
          assert.ok(line.includes("--proto '=https'") && line.includes("--tlsv1.2"), `${wf} curl must enforce HTTPS + TLS 1.2: ${line}`);
        }
      }
    }
  }
  const dynSamples = [["", "ho" + "me", "alice", "repo"].join("/"), ["", "sr" + "v", "shared", "file"].join("/"), `node.ts${".net"}/api`];
  for (const sample of dynSamples) assert.ok(FORBIDDEN_PRIVATE_LEAK_PATTERNS.some((re) => re.test(sample)), "Leak pattern failed on dynamic sample");
});

test("ci-node-full.yml opt-in build_provenance emits deterministic own-schema 0600 JSON, enforces S6 confinement, and rejects bad subjects/paths", () => {
  const full = fs.readFileSync(path.join(WORKFLOWS_DIR, "ci-node-full.yml"), "utf8");
  assert.match(full, /^\s+provenance-out:\n[\s\S]*?default:\s*""/m);
  assert.match(full, /^\s+provenance-subjects:\n[\s\S]*?default:\s*""/m);
  const provStep = extractWorkflowSteps(full).find((s) => s.id === "build_provenance");
  assert.ok(provStep && provStep.run, "ci-node-full.yml missing build_provenance step");
  assert.equal(provStep.ifExpr, "${{ inputs.provenance-out != '' }}");

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pudu-ci-prov-")), outside = fs.mkdtempSync(path.join(os.tmpdir(), "pudu-ci-prov-out-"));
  try {
    fs.mkdirSync(path.join(tmp, "dist"), { recursive: true });
    const fA = path.join(tmp, "dist", "a.bin"), fB = path.join(tmp, "dist", "b.bin");
    fs.writeFileSync(fA, "alpha-artifact\n"); fs.writeFileSync(fB, "beta-artifact\n");
    const shaA = crypto.createHash("sha256").update("alpha-artifact\n").digest("hex");
    const shaB = crypto.createHash("sha256").update("beta-artifact\n").digest("hex");
    const baseEnv = {
      GITHUB_WORKSPACE: tmp, PROVENANCE_OUT: "reports/prov.json", PROVENANCE_SUBJECTS: "dist/b.bin,\ndist/a.bin",
      BUILD_SCRIPTS: "build:web, build:ext", IGNORE_SCRIPTS: "true", NODE_VERSION_INPUT: "22",
      GH_REPOSITORY: "org/demo", GH_SHA: "a".repeat(40), GH_REF: "refs/heads/main",
      GH_WORKFLOW_REF: "org/pudu-ci-workflows/.github/workflows/ci-node-full.yml@refs/heads/main", GH_RUN_ID: "42", GH_RUN_ATTEMPT: "1",
    };

    const sumFile = path.join(tmp, "summary.md");
    const r1 = runBashScript(provStep.run, { cwd: tmp, env: { ...baseEnv, GITHUB_STEP_SUMMARY: sumFile } });
    assert.equal(r1.status, 0, r1.stderr);
    const outPath = path.join(tmp, "reports", "prov.json");
    assert.equal(fs.lstatSync(outPath).mode & 0o777, 0o600);
    const raw1 = fs.readFileSync(outPath, "utf8"), doc = JSON.parse(raw1);
    assert.equal(doc.schema, "pudu-ci-workflows/build-provenance/v1");
    assert.deepEqual(doc.subjects, [{ path: "dist/a.bin", sha256: shaA, bytes: 15 }, { path: "dist/b.bin", sha256: shaB, bytes: 14 }]);
    assert.ok(!/slsa|in-toto/i.test(raw1), "own provenance schema must not claim slsa/in-toto URIs");
    const md = fs.readFileSync(sumFile, "utf8");
    assert.ok(md.includes("pudu-ci-workflows/build-provenance/v1") && !md.includes("reports/prov.json"));

    // Byte-for-byte determinism + cleanMeta redacts token-bearing metadata to "unknown"
    assert.equal(runBashScript(provStep.run, { cwd: tmp, env: baseEnv }).status, 0);
    assert.equal(fs.readFileSync(outPath, "utf8"), raw1);
    const dirtyOut = path.join(tmp, "reports", "dirty-meta.json");
    assert.equal(runBashScript(provStep.run, { cwd: tmp, env: { ...baseEnv, PROVENANCE_OUT: "reports/dirty-meta.json", GH_REF: `refs/heads/feat_${["ghp", "12345678901234567890"].join("_")}` } }).status, 0);
    assert.equal(JSON.parse(fs.readFileSync(dirtyOut, "utf8")).source.ref, "unknown");

    // Fail-closed exit 2: empty/missing/dup/self/symlink/traversal subjects & unsafe provenance-out/ignore-scripts/summary (0 side effects)
    fs.symlinkSync(outside, path.join(tmp, "linked_dir")); fs.writeFileSync(path.join(outside, "ext.bin"), "ext");
    fs.mkdirSync(path.join(tmp, "dir_target")); fs.writeFileSync(path.join(tmp, "reg_file"), "x");
    for (const ov of [
      { PROVENANCE_SUBJECTS: "" }, { PROVENANCE_SUBJECTS: " , \n " }, { PROVENANCE_SUBJECTS: "dist/missing.bin" },
      { PROVENANCE_SUBJECTS: "dist" }, { PROVENANCE_SUBJECTS: "dist/a.bin,dist/a.bin" }, { PROVENANCE_SUBJECTS: "reports/prov.json" },
      { PROVENANCE_SUBJECTS: "linked_dir/ext.bin" }, { PROVENANCE_SUBJECTS: "../outside.bin" }, { PROVENANCE_SUBJECTS: ".git/config" },
      { PROVENANCE_OUT: "../esc.json" }, { PROVENANCE_OUT: "/tmp/abs.json" }, { PROVENANCE_OUT: "linked_dir/p.json" },
      { PROVENANCE_OUT: "reg_file/p.json" }, { PROVENANCE_OUT: "dir_target" }, { PROVENANCE_OUT: ".git/config" },
      { PROVENANCE_OUT: "-flag.json" }, { PROVENANCE_OUT: " reports/prov.json\n" }, { IGNORE_SCRIPTS: "maybe" },
    ]) {
      assert.equal(runBashScript(provStep.run, { cwd: tmp, env: { ...baseEnv, ...ov } }).status, 2, `expected exit 2 for ${JSON.stringify(ov)}`);
    }
    const sentinel = path.join(outside, "prov-sentinel.txt"); fs.writeFileSync(sentinel, "INTACT\n");
    const symSum = path.join(tmp, "sym-prov-sum.md"); fs.symlinkSync(sentinel, symSum);
    assert.equal(runBashScript(provStep.run, { cwd: tmp, env: { ...baseEnv, PROVENANCE_OUT: "reports/no-write-bad-sum.json", GITHUB_STEP_SUMMARY: symSum } }).status, 2);
    assert.equal(fs.existsSync(path.join(tmp, "reports", "no-write-bad-sum.json")), false);
    assert.equal(fs.readFileSync(sentinel, "utf8"), "INTACT\n");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});
