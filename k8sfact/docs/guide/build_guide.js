/*
 * Builds the K8s-FACT Implementation & Reproduction Guide as a Word document.
 *
 * This is the practical companion to the dissertation: a file inventory, the
 * diagrams, a week-by-week build order mapped to the proposal's 38-week schedule,
 * exact commands for AKS and Minikube, how to run each experiment and collect the
 * results, and troubleshooting. It is written so that someone could reproduce the
 * whole project from it.
 */

const fs = require("fs");
const path = require("path");
const {
  Document, Packer, Paragraph, TextRun, HeadingLevel, AlignmentType, PageBreak,
  Table, TableRow, TableCell, WidthType, ShadingType, ImageRun, Header, Footer,
  PageNumber, TableOfContents,
} = require("docx");

const FIG = path.resolve(__dirname, "../diagrams");
const ACCENT = "1F5673", INK = "1A1A2E", MUTE = "5B5B74", HL = "yellow", CODEBG = "F4F4F7";

const T = (text, o = {}) => new TextRun({ text, size: o.size ?? 22, font: "Calibri", bold: o.bold, italics: o.i, color: o.color, highlight: o.hl });
const P = (text, o = {}) => new Paragraph({ spacing: { after: o.after ?? 140, line: 272, before: o.before ?? 0 }, alignment: o.align, children: Array.isArray(text) ? text : [T(text, o)] });
const H1 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_1, children: [new TextRun({ text: t })] });
const H2 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_2, children: [new TextRun({ text: t })] });
const H3 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_3, children: [new TextRun({ text: t })] });
const bullet = (text, level = 0) => new Paragraph({ bullet: { level }, spacing: { after: 70, line: 262 }, children: Array.isArray(text) ? text : [T(text)] });

function para(parts, o = {}) {
  const ch = [];
  for (const p of parts) {
    if (typeof p === "string") ch.push(T(p));
    else if (p.b) ch.push(T(p.b, { bold: true }));
    else if (p.i) ch.push(T(p.i, { i: true }));
    else if (p.code) ch.push(new TextRun({ text: p.code, size: 20, font: "Consolas" }));
    else if (p.hl) ch.push(T(p.hl, { hl: HL }));
  }
  return new Paragraph({ spacing: { after: o.after ?? 140, line: 272 }, children: ch });
}

// Code block: monospace lines on a shaded background.
function code(lines, o = {}) {
  const arr = Array.isArray(lines) ? lines : lines.split("\n");
  return arr.map((ln, i) => new Paragraph({
    spacing: { after: i === arr.length - 1 ? (o.after ?? 150) : 0, before: i === 0 ? 40 : 0, line: 250 },
    shading: { type: ShadingType.CLEAR, fill: CODEBG },
    border: { left: { color: ACCENT, space: 6, style: "single", size: 12 } },
    indent: { left: 120 },
    children: [new TextRun({ text: ln === "" ? " " : ln, font: "Consolas", size: 18, color: "222233" })],
  }));
}

function figure(file, cap, w = 560) {
  const ratios = { "fig1_problem.png": 600/1180, "fig2_architecture.png": 680/1060, "fig3_sequence.png": 760/1040, "fig4_layers.png": 620/920, "fig5_integrity.png": 560/1020, "fig6_experiment.png": 560/1000 };
  const r = ratios[file] ?? 0.62;
  return [
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 120, after: 50 }, children: [new ImageRun({ type: "png", data: fs.readFileSync(path.join(FIG, file)), transformation: { width: w, height: Math.round(w * r) } })] }),
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 180 }, children: [T(cap, { i: true, size: 19, color: MUTE })] }),
  ];
}

function tbl(rows, widths, cap) {
  const total = widths.reduce((a, b) => a + b, 0);
  const row = (cells, head) => new TableRow({ tableHeader: head, children: cells.map((c, i) => new TableCell({
    width: { size: widths[i], type: WidthType.DXA },
    shading: head ? { type: ShadingType.CLEAR, fill: ACCENT } : undefined,
    margins: { top: 50, bottom: 50, left: 90, right: 90 },
    children: [new Paragraph({ spacing: { after: 0, line: 246 }, children: [typeof c === "object" && c.code
      ? new TextRun({ text: c.code, font: "Consolas", size: 17, color: INK })
      : T(typeof c === "object" ? c.t : String(c), { bold: head, color: head ? "FFFFFF" : INK, size: 18 })] })],
  })) });
  const out = [new Table({ columnWidths: widths, width: { size: total, type: WidthType.DXA }, rows: [row(rows[0], true), ...rows.slice(1).map((r) => row(r, false))] })];
  if (cap) out.push(new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 60, after: 200 }, children: [T(cap, { i: true, size: 19, color: MUTE })] }));
  return out;
}

function note(label, lines, fill) {
  const out = [new Paragraph({ spacing: { before: 60, after: 30 }, shading: { type: ShadingType.CLEAR, fill: fill || "FFF8E1" }, children: [T("  " + label, { bold: true, size: 20, color: "6B5900" })] })];
  (Array.isArray(lines) ? lines : [lines]).forEach((l) => out.push(new Paragraph({ spacing: { after: 20 }, shading: { type: ShadingType.CLEAR, fill: fill || "FFF8E1" }, children: [T("  " + l, { size: 19, color: "5C4E00" })] })));
  out.push(new Paragraph({ spacing: { after: 140 }, children: [] }));
  return out;
}
const pb = () => new Paragraph({ children: [new PageBreak()] });
const gap = (h = 120) => new Paragraph({ spacing: { after: h }, children: [] });

const body = [];
const B = (...xs) => xs.forEach((x) => Array.isArray(x) ? x.forEach((y) => body.push(y)) : body.push(x));

// ---- title ----
B(
  gap(500),
  P([T("K8s-FACT", { bold: true, size: 48, color: ACCENT })], { align: AlignmentType.CENTER, after: 80 }),
  P([T("Implementation & Reproduction Guide", { bold: true, size: 32, color: INK })], { align: AlignmentType.CENTER, after: 160 }),
  P([T("A step-by-step companion to the dissertation: how to build the environment, deploy the framework, run the experiments and reproduce the results", { i: true, size: 22, color: MUTE })], { align: AlignmentType.CENTER, after: 360 }),
  P([T("MSc Computer Forensics and Cyber Security — University of Greenwich", { size: 22 })], { align: AlignmentType.CENTER, after: 80 }),
  P([T("⟦ Your name ⟧   ·   ⟦ Month, Year ⟧", { size: 22, hl: HL })], { align: AlignmentType.CENTER }),
  pb(),
  H1("Contents"),
  new TableOfContents("Contents", { hyperlink: true, headingStyleRange: "1-2" }),
  P([T("(Right-click → Update Field to populate page numbers.)", { i: true, size: 19, color: MUTE })]),
  pb(),
);

// =====================================================================
// 1  OVERVIEW
// =====================================================================
B(
  H1("1  What this guide covers"),
  para([
    "This guide is the practical companion to the dissertation. The dissertation explains ", { i: "why" }, " the framework is designed as it is; this guide explains ", { i: "how" }, " to build the environment, deploy the framework, run the six attack scenarios and produce the numbers that go into Chapter 6. It is written so that an examiner, or you in six months, could reproduce the project from scratch.",
  ]),
  para([{ b: "How the pieces fit together.", }, " Figure 1 shows the system you will build. The rest of the guide walks through building it from the bottom up."]),
  ...figure("fig2_architecture.png", "Figure 1  The system you will build, deploy and exercise.", 580),
  para([{ b: "Prerequisites.", }, " You will need: a workstation with Python 3.10+, Docker, kubectl, Helm, and git; either an Azure for Students subscription (for the AKS path) or enough local RAM for Minikube (the fallback path); and the project repository. Every command below is given for a POSIX shell."]),
  ...note("A note on order", [
    "Do the work in the order of §8 (the week-by-week plan). The sections before it are reference — read §2 to understand the files, then follow §8, dipping into §5–§7 for the exact commands as each week calls for them.",
  ]),
  pb(),

  // =====================================================================
  H1("2  File inventory"),
  para(["Everything in the repository, and what it is for. Paths are relative to the repository root."]),

  H2("2.1  The framework — src/k8sfact/"),
  ...tbl([
    ["File", "Responsibility"],
    [{code:"__init__.py"}, "Version and the FSR catalogue (the ten requirements)."],
    [{code:"config.py"}, "All configuration: trigger, collection, termination, store policies. Hashed into every package as the configuration fingerprint."],
    [{code:"integrity.py"}, "SHA-256 hashing at source, Merkle tree, manifest, hash chain, and their verifiers."],
    [{code:"custody.py"}, "Append-only, hash-chained chain-of-custody ledger aligned to ISO/IEC 27037."],
    [{code:"store.py"}, "Evidence store: digesting writer, package sealing, write-once protection, chain tip."],
    [{code:"triggers.py"}, "Falco event parsing and the policy evaluator (threshold, cooldown, dedup, rate limit)."],
    [{code:"kube.py"}, "Kubernetes API client wrapper (deadline-aware, preserves objects as served)."],
    [{code:"termination.py"}, "The finalizer interposer and its watchdog — the core contribution."],
    [{code:"collectors/"}, "The seven layer collectors (runtime, logs, descriptor, cluster context, Velero, audit, cloud)."],
    [{code:"orchestrator.py"}, "Runs an acquisition end to end: hold → collect → release → seal → self-evaluate."],
    [{code:"server.py"}, "The Falcosidekick webhook receiver and metrics endpoints."],
    [{code:"verify.py"}, "The independent verifier (no cluster access needed)."],
    [{code:"evaluation.py"}, "The FSR scoring instrument and the cross-run summariser."],
    [{code:"cli.py"}, "Command-line interface: serve, acquire, verify, evaluate, summarise, sweep, config."],
  ], [2400, 6800], "Table 2.1  The framework source files."),

  H2("2.2  Tests, deployment, experiments and docs"),
  ...tbl([
    ["Path", "Contents"],
    [{code:"tests/"}, "100+ automated tests, the in-memory cluster double (fake_cluster.py), and the adversarial integrity tests."],
    [{code:"deploy/manifests/"}, "Namespace, RBAC (least-privilege), ConfigMap, Secret, PVC, Deployment, Service."],
    [{code:"deploy/falco/"}, "Falco + Falcosidekick Helm values wiring detection to the collector."],
    [{code:"deploy/audit/"}, "The API-server audit policy written for forensic value."],
    [{code:"experiments/attacks/"}, "scenarios.yaml — the six scenarios, fully specified and documented."],
    [{code:"experiments/evaluate/"}, "score_recovery.py (the blind scorer) and tool_assessments.yaml (the FSR data)."],
    [{code:"experiments/demo_offline.py"}, "Runs the whole pipeline against the double — no cluster needed."],
    [{code:"docs/diagrams/"}, "gen_diagrams.py and the six figures (SVG + PNG)."],
    [{code:"Dockerfile"}, "Distroless, non-root container image."],
    [{code:"pyproject.toml"}, "Package metadata, dependencies and the k8sfact console script."],
  ], [2700, 6500], "Table 2.2  The supporting files."),
  pb(),

  // =====================================================================
  H1("3  The diagrams"),
  para(["All six figures are in docs/diagrams/ as both SVG (for the report) and PNG (for Word). Regenerate them any time with:"]),
  ...code(["python docs/diagrams/gen_diagrams.py"]),
  para(["They are reproduced here so this guide is self-contained."]),
  ...figure("fig1_problem.png", "Figure 2 (report Fig. 2.1)  The ephemeral evidence problem — the timing the project exploits.", 560),
  ...figure("fig3_sequence.png", "Figure 3 (report Fig. 5.2)  The acquisition sequence — hold, collect in volatility order, release, seal.", 560),
  ...figure("fig4_layers.png", "Figure 4 (report Fig. 5.3)  The seven evidence layers, acquired most-volatile first.", 500),
  ...figure("fig5_integrity.png", "Figure 5 (report Fig. 5.4)  The tamper-evident structure: Merkle tree, hash chain, custody ledger.", 560),
  ...figure("fig6_experiment.png", "Figure 6 (report Fig. 3.1)  The controlled experimental design.", 540),
  pb(),

  // =====================================================================
  H1("4  Quick start: see it work in five minutes"),
  para(["Before building any cluster, prove the pipeline works on your laptop. This uses the in-memory cluster double, so it needs no Kubernetes at all."]),
  ...code([
    "git clone <your-repo-url> k8s-fact && cd k8s-fact",
    "python -m venv .venv && source .venv/bin/activate",
    "pip install -e .",
    "pip install pytest pyyaml          # test + experiment deps",
    "",
    "# 1. Run the full test suite (should be all green)",
    "python -m pytest -q",
    "",
    "# 2. Run the whole acquisition → seal → verify → tamper-detect pipeline",
    "python experiments/demo_offline.py",
    "",
    "# 3. Render the tool-comparison matrix",
    "python -m k8sfact.cli evaluate experiments/evaluate/tool_assessments.yaml --findings",
  ]),
  ...note("What you should see", [
    "pytest: 100+ passed. demo_offline: three acquisitions, an INTACT chain and custody ledger, and a tamper test that FAILS verification when a bit is flipped and PASSES when restored. evaluate: the FSR matrix with K8s-FACT highest and FSR-3 the field-wide gap.",
  ], "D8ECE2"),
  para([{ b: "Record these outputs.", }, " The pytest pass count goes into report §5.6; the evaluate matrix is report Table 6.1."]),
  pb(),
);


// =====================================================================
// 5  BUILDING THE ENVIRONMENT
// =====================================================================
B(
  H1("5  Building the experimental environment"),
  para(["Two paths are given. The ", { b: "Minikube path" }, " (§5.1) is reproducible on a laptop and is the fallback the proposal identified for the demonstration. The ", { b: "AKS path" }, " (§5.2) is the realistic target and exercises the cloud-activity layer. Build Minikube first — it is faster to iterate on — then move to AKS once the pipeline works."]),

  H2("5.1  Minikube path (local, reproducible)"),
  ...code([
    "# Start a cluster with enough resources and audit logging enabled",
    "minikube start --cpus=4 --memory=8192 --kubernetes-version=v1.29.4 \\",
    "  --extra-config=apiserver.audit-policy-file=/etc/ssl/certs/audit-policy.yaml \\",
    "  --extra-config=apiserver.audit-log-path=/var/log/audit.log",
    "",
    "# (Mount the audit policy so the API server can read it)",
    "minikube cp deploy/audit/audit-policy.yaml /etc/ssl/certs/audit-policy.yaml",
    "minikube ssh 'sudo systemctl restart kubelet' 2>/dev/null || true",
  ]),
  ...note("Minikube limitations (state these in report §3.3)", [
    "No CSI snapshot driver by default → the Velero volume-snapshot layer will record an explained absence. That is expected and is handled gracefully.",
    "The kubelet checkpoint endpoint may be disabled → memory acquisition (AS-03) may record an explained absence. If so, say so in report §6.2 — it is an honest, defensible finding, not a failure.",
  ]),

  H2("5.2  AKS path (realistic target)"),
  para(["With the Azure for Students credit from the proposal's resource table:"]),
  ...code([
    "az login",
    "az group create --name k8sfact-rg --location uksouth",
    "az aks create --resource-group k8sfact-rg --name k8sfact-aks \\",
    "  --node-count 2 --node-vm-size Standard_B2ms \\",
    "  --kubernetes-version 1.29 --generate-ssh-keys",
    "az aks get-credentials --resource-group k8sfact-rg --name k8sfact-aks",
    "",
    "# Enable the AKS audit diagnostic category to a Log Analytics workspace",
    "# (Portal: AKS cluster → Diagnostic settings → add → 'kube-audit' + 'kube-audit-admin'",
    "#  → send to Log Analytics). This is the AKS equivalent of the audit policy.",
  ]),
  ...note("Cost control", [
    "Stop the cluster when not in use:  az aks stop --name k8sfact-aks --resource-group k8sfact-rg  — this preserves the $100 student credit. Restart with az aks start.",
  ]),

  H2("5.3  Install the detection and preservation stack"),
  ...code([
    "# Falco + Falcosidekick, wired to the collector",
    "helm repo add falcosecurity https://falcosecurity.github.io/charts && helm repo update",
    "helm install falco falcosecurity/falco --namespace falco --create-namespace \\",
    "  -f deploy/falco/falcosidekick-values.yaml",
    "",
    "# ELK for audit aggregation (or use AKS Log Analytics on the AKS path)",
    "helm repo add elastic https://helm.elastic.co",
    "helm install elasticsearch elastic/elasticsearch --namespace logging --create-namespace",
    "",
    "# Velero (AKS path only; skip on Minikube)",
    "# Follow Velero's Azure plugin install with a storage account for the backup location.",
  ]),
  ...note("Before installing: set the webhook secret", [
    "Generate a shared secret and put the SAME value in both the collector's Secret and the Falcosidekick customHeaders:",
    "TOKEN=$(openssl rand -hex 32)",
    "Edit deploy/falco/falcosidekick-values.yaml → customHeaders: \"X-K8sfact-Token:$TOKEN\"",
    "You will reuse $TOKEN when deploying the collector (§6).",
  ]),
  pb(),

  // =====================================================================
  H1("6  Deploying K8s-FACT"),
  para(["Build the image, push it, set the config, and deploy."]),
  ...code([
    "# 1. Build and push the image (replace the registry)",
    "docker build -t <registry>/k8s-fact:1.0.0 .",
    "docker push <registry>/k8s-fact:1.0.0",
    "#    then edit deploy/manifests/10-config.yaml → image: <registry>/k8s-fact:1.0.0",
    "",
    "# 2. Namespace + least-privilege RBAC",
    "kubectl apply -f deploy/manifests/00-namespace-rbac.yaml",
    "",
    "# 3. The webhook secret (same TOKEN as in Falcosidekick)",
    "kubectl -n k8s-fact create secret generic k8s-fact-webhook \\",
    "  --from-literal=token=\"$TOKEN\"",
    "",
    "# 4. Config, storage and the collector",
    "kubectl apply -f deploy/manifests/10-config.yaml",
    "",
    "# 5. Confirm it is ready",
    "kubectl -n k8s-fact rollout status deploy/k8s-fact-collector",
    "kubectl -n k8s-fact logs deploy/k8s-fact-collector | head",
  ]),
  ...note("Set the profile", [
    "In deploy/manifests/10-config.yaml set environment_profile: minikube or aks. On Minikube also set collection.enable_volume_snapshot: false. The config you deploy is hashed into every package, so it is provable after the fact — this is report §5.5 / FSR-7.",
  ]),
  para([{ b: "Verify the wiring" }, " by triggering a benign detection and watching the collector accept it:"]),
  ...code([
    "kubectl -n k8s-fact logs -f deploy/k8s-fact-collector &",
    "kubectl run probe --image=busybox --restart=Never -- sh -c 'sleep 3600'",
    "kubectl exec probe -- sh -c 'id'      # trips 'Terminal shell in container'",
    "# the collector log should show: trigger accepted → hold applied → acquisition complete",
  ]),
  pb(),

  // =====================================================================
  H1("7  Running the experiments"),
  para(["Each scenario is run under both conditions (control = observe, treatment = finalizer), at least 30 times each, per report §3.5. The scenarios are specified in experiments/attacks/scenarios.yaml; run them by following each scenario's documented emulation steps against a freshly-deployed target pod."]),

  H2("7.1  The procedure for one scenario-condition cell"),
  ...tbl([
    ["Step", "Action"],
    ["1", "Set termination.mode in the ConfigMap to 'observe' (control) or 'finalizer' (treatment); redeploy the collector."],
    ["2", "Deploy a fresh target workload (a synthetic pod; use one mounting a PVC for volume-snapshot scenarios)."],
    ["3", "Point the collector's evidence root at a per-cell directory (e.g. runs/AS-06/treatment/) so the cells don't mix."],
    ["4", "Execute the scenario's emulation steps from scenarios.yaml. For AS-06, issue the forced deletion as the final step."],
    ["5", "Wait for the acquisition to complete (watch the collector log or /stats)."],
    ["6", "Record the in-memory / file / log marker strings the scenario printed — the scorer needs them."],
    ["7", "Repeat 30 times (script the loop); then switch condition and repeat."],
  ], [700, 8500], "Table 7.1  The procedure for one scenario-condition cell (30 replications)."),
  ...note("Capture your markers", [
    "Scenarios AS-01, AS-03 and AS-06 print a unique marker (e.g. FORENSIC_MEMORY_MARKER_AS03_...). Record each run's marker; you pass it to the scorer so it can check whether that exact evidence was recovered. A simple approach: have your loop write each marker to a file alongside the evidence root.",
  ]),

  H2("7.2  Scoring recovery (produces Table 6.2)"),
  ...code([
    "python experiments/evaluate/score_recovery.py \\",
    "  --scenarios experiments/attacks/scenarios.yaml \\",
    "  --evidence-root runs/AS-06/treatment \\",
    "  --scenario-id AS-06 --condition treatment \\",
    "  --memory-marker \"$AS06_MARKER\" --log-marker \"$AS06_MARKER\" \\",
    "  --out scores/AS-06-treatment.jsonl --json",
    "",
    "# repeat for each scenario and condition; the --json summary gives",
    "# the mean/median recovery rate and, when both conditions are present,",
    "# the volatile-recovery lift that is the headline result.",
  ]),

  H2("7.3  Verifying integrity (produces §6.4)"),
  ...code([
    "k8sfact verify runs/AS-06/treatment --json      # one cell",
    "k8sfact verify runs --verbose                    # everything, with the chain + ledger",
    "# every intact package should PASS; the chain and custody ledger should be INTACT.",
  ]),

  H2("7.4  Timing and overhead (produces Table 6.3)"),
  ...code([
    "# Live metrics while running:",
    "kubectl -n k8s-fact port-forward deploy/k8s-fact-collector 8080:8080 &",
    "curl -s localhost:8080/stats | python -m json.tool",
    "# or aggregate across sealed packages:",
    "k8sfact summarise runs --json",
  ]),
  pb(),

  // =====================================================================
  H1("8  Week-by-week plan (mapped to the 38-week schedule)"),
  para(["This maps the proposal's schedule (Appendix A of the report) onto concrete tasks using the files above. It is the recommended order of work."]),
  ...tbl([
    ["Weeks", "Objective", "What to do", "Deliverable"],
    ["1–10", "Obj. 1", "Read the sources in the report's References; read §1–§3 of the dissertation; set up your dev environment and run the Quick Start (§4).", "Literature notes; Ch.2 draft; working Quick Start."],
    ["10–15", "Obj. 1", "Write the literature review (Ch.2) and the tool survey (Ch.4). Run KubeForenSys and Velociraptor; replace the documentation-based FSR scores with your own observations in tool_assessments.yaml.", "Ch.2 and Ch.4; updated FSR matrix (Table 6.1)."],
    ["15–25", "Obj. 2", "Build the environment: Minikube first (§5.1), then AKS (§5.2); install the stack (§5.3); deploy K8s-FACT (§6); verify the wiring.", "Running instrumented cluster; config files + screenshots for Ch.5."],
    ["25–30", "Obj. 3", "Run the six scenarios under both conditions (§7.1), 30× each. Collect evidence packages and markers.", "runs/ corpus; Ch.6 §6.2 data."],
    ["30–33", "Obj. 4", "This is where the framework itself is the artefact — it is already implemented. Score recovery (§7.2), verify integrity (§7.3), gather timings (§7.4). Fill Tables 6.2–6.3, Figure 6.1 and §6.4.", "Completed Chapter 6 tables and figure."],
    ["33–35", "Obj. 5", "Write the critical evaluation (Ch.7) against your measured results. Finalise the comparative discussion (§6.1).", "Chapter 7; §6.1 prose."],
    ["35–38", "Obj. 6", "Compile the final report: update all highlighted ⟦INSERT⟧ slots, update the TOC fields, proofread, export to PDF. Package the artefacts (Appendix C).", "Final dissertation + artefact repository."],
  ], [900, 900, 5300, 2100], "Table 8.1  Week-by-week plan mapped to the proposal's 38-week, 600-hour schedule."),
  pb(),

  // =====================================================================
  H1("9  Filling in the report's data slots"),
  para(["The dissertation report is complete except for the numbers only your runs can produce. Every slot is highlighted in amber and says what to insert. Here is the checklist, with the command that produces each."]),
  ...tbl([
    ["Report location", "What to insert", "Command / source"],
    ["Title page, headers", "Your name, ID, dates, supervisor", "— (type them in)"],
    ["§5.6", "Exact test pass count and coverage", {code:"pytest -q"}],
    ["Table 6.1 + §6.1", "FSR scores (if you re-scored the tools)", {code:"k8sfact.cli evaluate ..."}],
    ["Table 6.2 + §6.2", "Recovery rates per scenario/condition", {code:"score_recovery.py"}],
    ["Figure 6.1", "Grouped bar chart of recovery", "plot from the scorer's JSON"],
    ["Table 6.3 + §6.3", "Latency and overhead", {code:"k8sfact summarise"}],
    ["§6.4", "Verification outcomes", {code:"k8sfact verify runs --json"}],
    ["Appendix A", "Your actual Gantt chart", "— (from your proposal, updated)"],
    ["Appendix C", "Repo URL / commit hash", "— (your submission details)"],
  ], [2200, 3800, 3200], "Table 9.1  Every data slot in the report and how to fill it."),
  ...note("Before you submit", [
    "Search the report for the highlight colour (or the ⟦ character) and confirm every slot is filled. Then, in Word, select all (Ctrl+A) and press F9 to update the Table of Contents page numbers.",
  ], "D8ECE2"),

  // =====================================================================
  H1("10  Troubleshooting"),
  ...tbl([
    ["Symptom", "Likely cause and fix"],
    ["Collector not ready (/readyz 503)", "No Kubernetes connection — check the ServiceAccount and RBAC (00-namespace-rbac.yaml) are applied and the pod can reach the API server."],
    ["Detections arrive but nothing is acquired", "Webhook secret mismatch — the token in the collector Secret must equal Falcosidekick's X-K8sfact-Token header. Check collector logs for 'unauthorised'."],
    ["Every trigger is 'suppressed'", "Policy threshold or cooldown — check trigger.priority_threshold and that the namespace isn't in excluded_namespaces. The log states the exact reason for each."],
    ["Finalizer left on a pod (undeletable)", "The watchdog and startup sweep normally reap these. Force-clear with: k8sfact sweep. Then check why the collector crashed."],
    ["checkpoint_attempts all 404", "The kubelet ContainerCheckpoint feature gate is off (common on managed clusters). Memory acquisition is unavailable; this is recorded as an explained gap. Report it honestly."],
    ["Velero availability 'CRDs not present'", "Velero isn't installed, or you're on Minikube. Set collection.enable_volume_snapshot: false; the layer records an explained absence."],
    ["Compressed artefact fails verification", "Already fixed in this codebase (the verifier decompresses before hashing). If you see it, you have an older build — rebuild from the current source."],
  ], [3100, 6100], "Table 10.1  Common problems and their fixes."),
  P([T("For anything else, the collector logs every decision and every collector outcome with a reason, and the custody ledger records the same — start there.", { i: true })]),
);

// =====================================================================
// ASSEMBLY
// =====================================================================
const doc = new Document({
  creator: "K8s-FACT guide",
  title: "K8s-FACT Implementation & Reproduction Guide",
  styles: { default: {
    document: { run: { font: "Calibri", size: 22, color: INK } },
    title: { run: { font: "Calibri", size: 48, bold: true, color: ACCENT }, paragraph: { spacing: { after: 160 } } },
    heading1: { run: { font: "Calibri", size: 29, bold: true, color: ACCENT }, paragraph: { spacing: { before: 280, after: 140 }, keepNext: true, outlineLevel: 0 } },
    heading2: { run: { font: "Calibri", size: 24, bold: true, color: INK }, paragraph: { spacing: { before: 200, after: 100 }, keepNext: true, outlineLevel: 1 } },
    heading3: { run: { font: "Calibri", size: 22, bold: true, color: "33334D" }, paragraph: { spacing: { before: 150, after: 80 }, keepNext: true, outlineLevel: 2 } },
  } },
  sections: [{
    properties: { page: { size: { width: 11906, height: 16838 }, margin: { top: 1134, bottom: 1134, left: 1304, right: 1134 } } },
    headers: { default: new Header({ children: [new Paragraph({ alignment: AlignmentType.RIGHT, spacing: { after: 0 }, border: { bottom: { color: "CCCCCC", space: 4, style: "single", size: 4 } }, children: [new TextRun({ text: "K8s-FACT — Implementation & Reproduction Guide", size: 16, font: "Calibri", color: MUTE })] })] }) },
    footers: { default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ children: ["Page ", PageNumber.CURRENT, " of ", PageNumber.TOTAL_PAGES], size: 16, font: "Calibri", color: MUTE })] })] }) },
    children: body,
  }],
});
Packer.toBuffer(doc).then((buf) => {
  const out = path.resolve(__dirname, "K8s-FACT_Implementation_Guide.docx");
  fs.writeFileSync(out, buf);
  console.log("WROTE", out, buf.length, "bytes");
}).catch((e) => { console.error("FAILED:", e); process.exit(1); });
