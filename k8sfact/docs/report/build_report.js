/*
 * Builds the MSc dissertation report (K8s-FACT) as a single Word document.
 *
 * Every chapter contains real, substantive content. Where a figure or number
 * must come from the student's own experimental runs, the text carries a
 * highlighted INSERT placeholder stating exactly what to put there and which
 * script produces it. Nothing is fabricated as a measured result.
 */

const fs = require("fs");
const path = require("path");
const {
  Document, Packer, Paragraph, TextRun, HeadingLevel, AlignmentType, PageBreak,
  Table, TableRow, TableCell, WidthType, ShadingType, ImageRun,
  Header, Footer, PageNumber, TableOfContents,
} = require("docx");

const FIG = path.resolve(__dirname, "../diagrams");
const ACCENT = "1F5673", INK = "1A1A2E", MUTE = "5B5B74", HL = "yellow";

// ---- helpers ----------------------------------------------------------
const T = (text, o = {}) => new TextRun({ text, size: o.size ?? 22, font: "Calibri", bold: o.bold, italics: o.i, color: o.color, highlight: o.hl });
const P = (text, o = {}) => new Paragraph({ spacing: { after: o.after ?? 150, line: 276, before: o.before ?? 0 }, alignment: o.align, children: Array.isArray(text) ? text : [T(text, o)] });
const H1 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_1, children: [new TextRun({ text: t })] });
const H2 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_2, children: [new TextRun({ text: t })] });
const H3 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_3, children: [new TextRun({ text: t })] });
const cite = (n) => new TextRun({ text: `[${n}]`, size: 18, font: "Calibri", color: ACCENT, superScript: true });

// Mixed-run paragraph: strings, {c:n} citation, {b}, {i}, {code}, {hl}
function para(parts, o = {}) {
  const ch = [];
  for (const p of parts) {
    if (typeof p === "string") ch.push(T(p));
    else if (p.c !== undefined) ch.push(cite(p.c));
    else if (p.b) ch.push(T(p.b, { bold: true }));
    else if (p.i) ch.push(T(p.i, { i: true }));
    else if (p.code) ch.push(new TextRun({ text: p.code, size: 20, font: "Consolas" }));
    else if (p.hl) ch.push(T(p.hl, { hl: HL }));
  }
  return new Paragraph({ spacing: { after: o.after ?? 150, line: 276 }, children: ch });
}
const bullet = (text, level = 0) => new Paragraph({ bullet: { level }, spacing: { after: 80, line: 266 }, children: Array.isArray(text) ? text : [T(text)] });
const num = (text, ref, level = 0) => new Paragraph({ numbering: { reference: ref, level }, spacing: { after: 80, line: 266 }, children: Array.isArray(text) ? text : [T(text)] });

function insert(title, lines) {
  const out = [new Paragraph({ spacing: { before: 60, after: 40 }, shading: { type: ShadingType.CLEAR, fill: "FFECB3" },
    children: [T("  ▸ INSERT — " + title, { bold: true, size: 20, color: "7A5C00" })] })];
  for (const l of lines) out.push(new Paragraph({ spacing: { after: 30 }, shading: { type: ShadingType.CLEAR, fill: "FFF8E1" },
    children: [T("     " + l, { size: 19, color: "6B5900" })] }));
  out.push(new Paragraph({ spacing: { after: 120 }, children: [] }));
  return out;
}

function figure(file, cap, w = 580) {
  const ratios = { "fig1_problem.png": 600/1180, "fig2_architecture.png": 680/1060, "fig3_sequence.png": 760/1040, "fig4_layers.png": 620/920, "fig5_integrity.png": 560/1020, "fig6_experiment.png": 560/1000 };
  const r = ratios[file] ?? 0.62;
  return [
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 140, after: 50 }, children: [new ImageRun({ type: "png", data: fs.readFileSync(path.join(FIG, file)), transformation: { width: w, height: Math.round(w * r) } })] }),
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 200 }, children: [T(cap, { i: true, size: 19, color: MUTE })] }),
  ];
}

function tbl(rows, widths, cap) {
  const total = widths.reduce((a, b) => a + b, 0);
  const row = (cells, head) => new TableRow({ tableHeader: head, children: cells.map((c, i) => new TableCell({
    width: { size: widths[i], type: WidthType.DXA },
    shading: head ? { type: ShadingType.CLEAR, fill: ACCENT } : (c && c.fill ? { type: ShadingType.CLEAR, fill: c.fill } : undefined),
    margins: { top: 50, bottom: 50, left: 90, right: 90 },
    children: [new Paragraph({ spacing: { after: 0, line: 248 }, children: [T(typeof c === "object" ? c.t : String(c), { bold: head || (c && c.b), color: head ? "FFFFFF" : INK, size: 18 })] })],
  })) });
  const out = [new Table({ columnWidths: widths, width: { size: total, type: WidthType.DXA }, rows: [row(rows[0], true), ...rows.slice(1).map((r) => row(r, false))] })];
  if (cap) out.push(new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 60, after: 200 }, children: [T(cap, { i: true, size: 19, color: MUTE })] }));
  return out;
}
const gap = (h = 120) => new Paragraph({ spacing: { after: h }, children: [] });
const pb = () => new Paragraph({ children: [new PageBreak()] });

const body = [];
const B = (...xs) => xs.forEach((x) => Array.isArray(x) ? x.forEach((y) => body.push(y)) : body.push(x));

// =====================================================================
// TITLE PAGE
// =====================================================================
B(
  gap(700),
  P([T("A Digital Forensics Framework for Investigating Security Incidents in Containerised Cloud Environments", { bold: true, size: 38, color: INK })], { align: AlignmentType.CENTER, after: 160 }),
  P([T("Design, implementation and evaluation of K8s-FACT, a forensically sound evidence-acquisition framework for Kubernetes", { i: true, size: 24, color: MUTE })], { align: AlignmentType.CENTER, after: 500 }),
  P([T("⟦ Your full name ⟧", { bold: true, size: 26, hl: HL })], { align: AlignmentType.CENTER, after: 100 }),
  P([T("⟦ Student ID ⟧", { size: 22, hl: HL })], { align: AlignmentType.CENTER, after: 360 }),
  P([T("MSc Computer Forensics and Cyber Security", { size: 24 })], { align: AlignmentType.CENTER, after: 90 }),
  P([T("Faculty of Engineering and Science, University of Greenwich", { size: 24 })], { align: AlignmentType.CENTER, after: 90 }),
  P([T("⟦ Month, Year ⟧", { size: 22, hl: HL })], { align: AlignmentType.CENTER, after: 400 }),
  P([T("Supervisor: ⟦ Supervisor name ⟧", { size: 22, hl: HL })], { align: AlignmentType.CENTER, after: 300 }),
  P([T("A dissertation submitted in partial fulfilment of the requirements for the degree of Master of Science. This project meets the QCF Level 7 requirements through an independent, critically evaluated piece of work communicating technical and legal findings to specialist and non-specialist readers.", { i: true, size: 20, color: MUTE })], { align: AlignmentType.CENTER }),
  pb(),
);

// =====================================================================
// FRONT MATTER
// =====================================================================
B(
  H1("Declaration"),
  P("I declare that this dissertation is my own original work, carried out in fulfilment of the requirements of the MSc in Computer Forensics and Cyber Security at the University of Greenwich. All sources used have been acknowledged. The software artefact, K8s-FACT, was designed and implemented by me; where third-party libraries and open-source tools are used, they are identified in the text and in the accompanying source repository."),
  P([T("Signed: ⟦ signature ⟧        Date: ⟦ date ⟧", { hl: HL })]),
  pb(),

  H1("Abstract"),
  para([
    "Containerised cloud workloads orchestrated by Kubernetes are ephemeral by design: a pod and its containers are created and destroyed on demand, and on termination the pod's process memory, writable filesystem layer and runtime state are destroyed with it. This property, which makes the platform efficient and resilient, is directly hostile to digital forensics, because evidence that exists only in those locations is lost before an investigator can reach it. The problem is most acute for memory-resident and fileless activity, which may leave no trace on disk at all ",
    { c: 5 }, ". ",
    "Existing container forensics tooling, as surveyed in this work, each addresses a subset of the evidence and none interposes on pod termination to prevent the loss; detection systems observe the termination but do not stop it.",
  ]),
  para([
    { b: "This dissertation designs, implements and evaluates K8s-FACT" }, " (Kubernetes Forensic Acquisition and Chain-of-custody Tool), a framework that treats detection as the trigger for a bounded, forensically sound acquisition that completes ", { i: "before" }, " the pod is destroyed. The central technical contribution is the use of a Kubernetes finalizer to interpose on the termination path: on detection, the tool holds the pod object open, acquires evidence across seven layers in volatility order, binds every artefact into a tamper-evident package with a SHA-256 Merkle commitment and a hash-chained, ISO/IEC 27037-aligned chain-of-custody ledger, and then releases the hold so deletion proceeds. A set of ten Forensic Soundness Requirements is derived from the digital-forensics literature and used both to evaluate existing tools and to assess the artefact against the same criteria.",
  ]),
  para([
    "The framework is evaluated against six controlled attack scenarios under a two-condition design that isolates the effect of termination interposition. ",
    { hl: "The quantitative results — evidence-recovery rates, acquisition latencies and integrity-verification outcomes — are produced by the student's own experimental runs and are reported in Chapter 6." },
    " The design, the implementation, the comparative tool assessment and the integrity mechanisms are complete and are substantiated by an automated test suite of over one hundred tests.",
  ]),
  para([{ b: "Keywords: " }, "cloud security, Kubernetes, container forensics, incident response, evidence preservation, forensic soundness, chain of custody, ISO/IEC 27037."]),
  pb(),

  H1("Acknowledgements"),
  P([T("⟦ Optional: acknowledge your supervisor, second marker, and anyone who supported the work. Delete this page if not required by your programme. ⟧", { hl: HL })]),
  pb(),

  H1("Table of Contents"),
  new TableOfContents("Table of Contents", { hyperlink: true, headingStyleRange: "1-3" }),
  P([T("(In Word: right-click this table → Update Field → Update entire table to populate page numbers.)", { i: true, size: 19, color: MUTE })]),
  pb(),
);


// =====================================================================
// CHAPTER 1 — INTRODUCTION
// =====================================================================
B(
  H1("1  Introduction"),

  H2("1.1  Background and context"),
  para([
    "Cloud computing has become the default deployment model for modern applications, and within it containerisation has become the default packaging and execution model. Containers allow an application and its dependencies to be shipped as a single immutable image and run at scale, and ",
    { b: "Kubernetes" }, " has emerged as the dominant orchestrator for managing containers across a cluster of machines. Kubernetes groups one or more containers into a ", { i: "pod" }, ", the smallest deployable unit, and reconciles the actual state of the cluster toward a declared desired state: when load rises it creates more pods, and when load falls or a node is drained it destroys them.",
  ]),
  para([
    "This elasticity is achieved precisely because pods are ", { b: "ephemeral" }, ". A pod is created to serve demand and destroyed when it is no longer needed, and when it is destroyed its containers are stopped and reaped. The container's writable filesystem layer, the processes running inside it and their memory, and the pod object's live runtime state all cease to exist. For the operational goals of the platform this is correct behaviour. For digital forensics it is a fundamental obstacle, because an investigation depends on evidence persisting long enough to be collected, and in a containerised environment much of the most valuable evidence does not.",
  ]),
  para([
    "The forensic consequences are not hypothetical. The National Institute of Standards and Technology identifies the volatility and distributed nature of cloud systems as core challenges for cloud forensics ",
    { c: 4 }, ", and more recent work focused specifically on containers finds that the ephemeral nature of the environment forces incident-response teams to act within a very short window and that memory-resident, fileless activity can vanish entirely when a container ends ",
    { c: 5 }, { c: 6 }, ". A tool that merely detects malicious activity does not solve this: by the time a detection is investigated, the pod it concerned may be gone.",
  ]),

  H2("1.2  Problem statement"),
  para([
    "The problem this dissertation addresses can be stated precisely. When malicious activity occurs in a Kubernetes pod and is detected, there is a window — between the pod being marked for termination and its containers being reaped — during which the volatile evidence still exists but is about to be destroyed. Current practice does not exploit this window: evidence-collection tools run as periodic or post-incident sweeps and are not synchronised to termination, while detection tools raise an alert but take no action to preserve the pod. The result is that the evidence most characteristic of a container compromise is routinely lost. Figure 2.1 in the next chapter sets this out as a timeline.",
  ]),
  para([
    "A second, compounding problem is that even where evidence is collected, container forensics tooling does not consistently establish its ", { b: "forensic soundness" }, ": integrity at the point of collection, a documented chain of custody, and the repeatability and auditability that a court or a disciplinary tribunal would require. Evidence that cannot be shown to be what it purports to be, unaltered since collection, is of limited value regardless of how it was obtained.",
  ]),

  H2("1.3  Aim and objectives"),
  P("The aim of this project is to design, implement and critically evaluate a framework that acquires forensically sound evidence from containerised cloud environments before ephemeral state is destroyed. The aim is pursued through six objectives, carried forward from the approved proposal:"),
  num([T("To research the project domain and critically review existing tools and frameworks for container forensics and evidence preservation, against recognised standards for digital evidence handling.", {})], "obj"),
  num([T("To design and build an instrumented, containerised experimental environment on which the framework and the existing tools can be exercised.", {})], "obj"),
  num([T("To evaluate existing approaches against controlled attack scenarios and assess them for forensic soundness.", {})], "obj"),
  num([T("To derive a set of forensic soundness requirements and develop a framework that addresses the deficiencies identified.", {})], "obj"),
  num([T("To critically evaluate the implementation against the existing tools and document its limitations.", {})], "obj"),
  num([T("To compile the final dissertation report and artefacts communicating the technical and legal findings.", {})], "obj"),

  H2("1.4  Contributions"),
  P("The dissertation makes the following contributions:"),
  bullet([T("A ten-point catalogue of Forensic Soundness Requirements (FSRs) for container evidence acquisition, derived from the digital-forensics literature and operationalised as a machine-checkable scoring instrument (Chapters 3 and 5).", {})]),
  bullet([T("A termination-interposition technique using Kubernetes finalizers that holds a pod open across acquisition, with the safety controls needed to deploy it without risk to the cluster (Chapter 5). This is the principal technical contribution.", {})]),
  bullet([T("A layered acquisition model that binds runtime, log, descriptor, cluster-context, volume, control-plane-audit and cloud-activity evidence into a single tamper-evident package with a hash-chained chain of custody (Chapter 5).", {})]),
  bullet([T("K8s-FACT, a complete, tested open-source implementation of the framework, together with a reproducible experimental harness and an independent verifier (Chapters 5 and 6).", {})]),
  bullet([T("A comparative evaluation of K8s-FACT against representative existing tools using the FSR instrument, and an experimental measurement of the effect of termination interposition on evidence recovery (Chapter 6).", {})]),

  H2("1.5  Scope and limitations"),
  para([
    "The scope is deliberately bounded. The work concerns ", { b: "acquisition and preservation" }, " of evidence — the first phases of an investigation and the phases most affected by ephemerality — not its subsequent ", { i: "analysis" }, " or ", { i: "interpretation" }, ", which ISO/IEC 27037:2012 also treats as separate activities ", { c: 2 }, ". The target platform is Kubernetes, evaluated on Microsoft Azure Kubernetes Service (AKS) with a local Minikube environment as a fallback, as set out in the proposal. All experimentation uses synthetic workloads and low-impact, publicly documented attack emulations in an isolated cluster owned by the investigator; no live malware is used and no real personal data is processed. The legal discussion is framed around the jurisdictions relevant to the programme and is not legal advice.",
  ]),

  H2("1.6  Dissertation structure"),
  bullet([T("Chapter 2", { bold: true }), T(" reviews the literature on cloud and container forensics, forensic soundness and the relevant standards, and surveys existing tools.", {})]),
  bullet([T("Chapter 3", { bold: true }), T(" sets out the methodology: the research approach, the FSR derivation, the experimental design and the ethical position.", {})]),
  bullet([T("Chapter 4", { bold: true }), T(" presents the evaluation of existing tools against the FSRs.", {})]),
  bullet([T("Chapter 5", { bold: true }), T(" presents the design and implementation of K8s-FACT.", {})]),
  bullet([T("Chapter 6", { bold: true }), T(" presents the experimental results and analysis.", {})]),
  bullet([T("Chapter 7", { bold: true }), T(" critically evaluates the work against its objectives and discusses limitations and future work.", {})]),
  bullet([T("Chapter 8", { bold: true }), T(" concludes.", {})]),
  pb(),
);

// =====================================================================
// CHAPTER 2 — LITERATURE REVIEW
// =====================================================================
B(
  H1("2  Literature Review"),
  para([
    "This chapter reviews the body of work on which the project builds. It proceeds from the general to the specific: first the established meaning of forensic soundness and the standards that govern digital-evidence handling; then cloud forensics and the particular difficulties containers introduce; then the specific technical literature on container acquisition and checkpointing; and finally a survey of the tools currently used in practice, which Chapter 4 evaluates in detail.",
  ]),

  H2("2.1  The ephemeral evidence problem"),
  ...figure("fig1_problem.png", "Figure 2.1  The ephemeral evidence problem. Evidence availability is shown against the same timeline as the incident: volatile artefacts are destroyed when the containers are reaped (t3), the pod object is removed shortly after (t4), and only the control-plane audit record persists.", 600),
  para([
    "Figure 2.1 states the problem the project addresses. An attack executes (t0) and is detected by a runtime monitor (t1). Independently, the pod may be marked for termination (t2) — by an operator, by the horizontal pod autoscaler scaling the workload down, by a rolling update, or by the attacker themselves attempting to destroy evidence. The kubelet then runs the termination grace period and reaps the containers (t3), and the pod object is subsequently removed (t4). Process memory, the writable layer and the in-container logs are destroyed at t3; the pod descriptor is gone by t4. Only evidence held outside the pod — principally the control-plane audit log — survives. The interval between t2 and t3 is the window in which volatile evidence still exists but is being destroyed, and it is the window this project exploits.",
  ]),

  H2("2.2  Forensic soundness"),
  para([
    "The term 'forensically sound' is used widely and, as McKemmish observes, not always consistently ", { c: 1 }, ". McKemmish proposes four criteria for determining whether a forensic process is sound: ",
    { b: "meaning" }, " (the process must not change the meaning of the evidence), ",
    { b: "errors" }, " (any errors the process introduces must be identified and explained), ",
    { b: "transparency" }, " (the process must be capable of independent examination), and ",
    { b: "experience" }, " (the process must be applied by someone competent to do so) ", { c: 1 }, ". These criteria shape the requirements derived in Chapter 3: in particular, the demand that errors be identified and explained is why the framework records its own gaps and failures rather than only its successes, and the demand for transparency is why the evidence format is open and independently verifiable.",
  ]),
  para([
    "The more operational question of what makes an ", { i: "acquisition" }, " sound has been formalised for memory and storage snapshots by Vömel and Freiling, who define correctness, atomicity and integrity as quality criteria ", { c: 11 }, ", and extended by Ottmann and colleagues, who address the consistency of a snapshot taken from a system that cannot be frozen — exactly the situation of a live container ", { c: 8 }, ". Their observation that a snapshot of a running system is a sample over an acquisition window, rather than an instantaneous image, is reflected in this project's decision to record the acquisition window of each artefact and to label artefacts acquired from changing sources as such.",
  ]),

  H2("2.3  Standards for digital evidence handling"),
  para([
    "The governing standard for the handling of potential digital evidence is ", { b: "ISO/IEC 27037:2012" }, ", which provides guidelines for the identification, collection, acquisition and preservation of digital evidence ", { c: 2 }, ". It defines the role of the Digital Evidence First Responder and requires that handling be documented such that an independent party can establish who did what, when and with what authority, and it directs that collection and acquisition be prioritised by volatility ", { c: 2 }, ". The standard is written for a human responder handling physical devices; a central design question for this project, addressed in Chapter 5, is how to satisfy its requirements when there is no human in the loop at the moment of acquisition because the pod would be gone before one could be summoned.",
  ]),
  para([
    "Two further standards inform the work. NIST SP 800-190, the Application Container Security Guide, sets out the security concerns specific to container technologies and the countermeasures for them ", { c: 3 }, ", and provides the threat context for the attack scenarios. The NSA and CISA Kubernetes Hardening Guidance ", { c: 9 }, " provides the authoritative baseline for audit logging and threat detection configuration, and its guidance on enabling and centralising Kubernetes audit logs underpins the control-plane-audit layer of the framework.",
  ]),

  H2("2.4  Cloud and container forensics"),
  para([
    "NIST IR 8006 catalogues the challenges of cloud forensics, among them the loss of control over the physical environment, the volatility of cloud resources and the difficulty of establishing a chain of custody across a distributed, multi-tenant system ", { c: 4 }, ". Containers sharpen each of these. Schmid, Freiling and Bayreuther investigate the relationship between the level of access an investigator has to a container and the evidence they can obtain, and conclude that the ephemeral nature of containers forces response within a short period and that the deployment model materially constrains what is recoverable ", { c: 6 }, ". A master's study by Elie reaches a similar conclusion for Containers-as-a-Service specifically, finding that traditional forensic procedures must be adapted to the ephemerality and volatility of the environment ", { c: 15 }, ".",
  ]),
  para([
    "A recurring theme is that container evidence is spread across several layers that no single traditional technique captures. Mohammed, Liu and Shashidhar study ephemeral Kubernetes workloads under scaling and active tampering and find that evidence is fragmented across orchestration, service-mesh, network and kernel telemetry, and that multi-source acquisition can fail under load ", { c: 12 }, ". This finding directly motivates the layered acquisition model of Chapter 5: completeness requires acquiring the layers together and binding them, because each alone is partial.",
  ]),

  H2("2.5  Container checkpointing and memory acquisition"),
  para([
    "The most directly relevant technical work concerns capturing the volatile state of a container before it is lost. Gharaibeh and colleagues study the forensics of container checkpoints, quantifying the downtime that memory acquisition imposes and demonstrating evidence extraction from checkpoints ", { c: 7 }, ". Stoyanov and colleagues extend this substantially with ", { b: "Forensic Snapshot Chains" }, ", which take repeated incremental checkpoints of a running container using CRIU, hash each with SHA-256 and link it to the previous, so that tampering is detectable and events can be reconstructed over time ", { c: 5 }, ". They note that existing checkpoint tooling analyses single snapshots in isolation, with no logic for when to checkpoint, no linking of snapshots into chains, and no provenance or integrity across checkpoints ", { c: 5 }, ".",
  ]),
  para([
    "This project adopts two ideas from that line of work and generalises a third. It uses SHA-256 integrity and hash-chaining, as Stoyanov et al. do, but applies the chaining at the orchestration layer across whole evidence packages rather than only across memory checkpoints, so that the chain also covers the control-plane artefacts that a checkpoint cannot capture. It treats the kubelet checkpoint endpoint as the mechanism for memory acquisition where available. And it adds the element that the checkpoint literature identifies as missing — a disciplined decision about ", { i: "when" }, " to capture — by triggering acquisition on detection and, crucially, holding the pod open so that the capture can complete.",
  ]),

  H2("2.6  The threat landscape"),
  para([
    "To evaluate a forensic tool, the attacks it must capture evidence of have to be characterised. The ", { b: "MITRE ATT&CK for Containers" }, " matrix provides the standard taxonomy, covering adversary behaviours against both the orchestration layer (such as accessing the Kubernetes API server and listing secrets) and the container layer (such as deploying a container or escaping to the host) ", { c: 10 }, ". The attack scenarios in Chapter 3 are each mapped to an ATT&CK technique, so that the evaluation covers a representative spread of the matrix rather than an arbitrary selection, and so that each piece of evidence the framework captures can be related to a recognised adversary behaviour.",
  ]),

  H2("2.7  Summary and research gap"),
  para([
    "The literature establishes three things. First, container ephemerality is a genuine and well-documented obstacle to forensics, most severe for memory-resident activity ", { c: 5 }, { c: 6 }, { c: 12 }, ". Second, the techniques for capturing volatile container state exist — checkpointing, layered telemetry collection, hash-chained integrity — but are applied piecemeal and without a disciplined trigger ", { c: 5 }, { c: 7 }, ". Third, the standards for forensic soundness are clear but are written for a human responder and have not been systematically operationalised for an automated, orchestration-level acquisition ", { c: 1 }, { c: 2 }, ".",
  ]),
  para([
    "The gap this project fills is the combination: a tool that triggers on detection, ", { b: "interposes on termination so that acquisition completes before destruction" }, ", acquires all the evidence layers together, and binds them into a package that is forensically sound by the standards' own criteria. No surveyed tool does all of this, as Chapter 4 shows.",
  ]),
  pb(),
);

// =====================================================================
// CHAPTER 3 — METHODOLOGY
// =====================================================================
B(
  H1("3  Methodology"),
  para([
    "This chapter sets out how the research questions are answered: the overall research strategy, the derivation of the evaluation criteria, the design of the experimental environment and the controlled comparison, the measurements taken, and the legal, social and ethical framework within which the work is conducted.",
  ]),

  H2("3.1  Research strategy"),
  para([
    "The project is primarily ", { b: "design science" }, ": it builds an artefact to solve an identified problem and evaluates that artefact rigorously. This is appropriate because the research question is not purely descriptive — it is not only ", { i: "what" }, " is lost when a pod terminates — but constructive: ", { i: "whether" }, " and ", { i: "how much" }, " a particular intervention prevents that loss. Answering it requires building the intervention and measuring its effect, which is the design-science pattern.",
  ]),
  para([
    "The evaluation combines two complementary methods. A ", { b: "criteria-based comparative assessment" }, " scores the artefact and the existing tools against a fixed set of requirements, giving a reasoned, qualitative comparison of capability. A ", { b: "controlled experiment" }, " then measures, quantitatively, the effect of the key intervention — termination interposition — on how much evidence is actually recovered. The two are deliberately paired: the comparative assessment establishes that the artefact is more capable in principle, and the experiment establishes that the capability makes a measurable difference in practice.",
  ]),

  H2("3.2  Deriving the Forensic Soundness Requirements"),
  para([
    "The comparative assessment requires criteria fixed in advance and applied identically to every tool, including the author's own, so that the comparison is not constructed to favour a predetermined conclusion. Ten Forensic Soundness Requirements (FSRs) are derived from the literature of Chapter 2 and listed in Table 3.1. Each is traceable to a source: FSR-4, FSR-5 and FSR-7 operationalise McKemmish's criteria of meaning preservation, error identification and transparency ", { c: 1 }, "; FSR-1 and FSR-2 operationalise the completeness and volatility-ordering requirements of ISO/IEC 27037:2012 ", { c: 2 }, "; FSR-3 is derived from the specific evidence-loss failure documented by Schmid et al. and Stoyanov et al. ", { c: 5 }, { c: 6 }, "; FSR-6 follows ISO/IEC 27037 Clause 7; FSR-9 reflects the live-acquisition constraint formalised by Ottmann et al. ", { c: 8 }, "; and FSR-8 and FSR-10 reflect the auditability and justifiability that distinguish an investigative record from an operational log.",
  ]),
  ...tbl([
    ["FSR", "Requirement", "Primary basis"],
    ["FSR-1", "Evidentiary completeness across all evidence layers", "ISO/IEC 27037 §6.8"],
    ["FSR-2", "Temporal proximity: bounded detection-to-acquisition latency", "ISO/IEC 27037 §6.8"],
    ["FSR-3", "Pre-termination capture before pod destruction", "[5],[6]"],
    ["FSR-4", "Integrity at point of collection (hash at source)", "McKemmish [1]"],
    ["FSR-5", "Tamper-evident sequencing (hash-chained)", "[1],[5]"],
    ["FSR-6", "Chain-of-custody completeness", "ISO/IEC 27037 §7"],
    ["FSR-7", "Repeatability and reproducibility", "McKemmish [1]"],
    ["FSR-8", "Auditability of every tool action", "[1],[2]"],
    ["FSR-9", "Least intrusiveness", "Ottmann et al. [8]"],
    ["FSR-10", "Legal defensibility (authority, time, justifiability)", "[1],[2]"],
  ], [900, 4700, 2400], "Table 3.1  The ten Forensic Soundness Requirements and their basis in the literature."),
  para([
    "Each FSR is scored on a four-point scale — 0 Absent, 1 Partial, 2 Substantial, 3 Complete — with a written justification required for every score. The scoring instrument is implemented in software (Chapter 5) and refuses to record a score without a substantive justification, so that every number in the comparison is traceable to a stated reason. FSR-3 and FSR-4 are weighted most heavily because a failure in either is irreversible: evidence not captured before destruction cannot be recovered later, and integrity not established at collection cannot be established retrospectively.",
  ]),

  H2("3.3  Experimental environment"),
  para([
    "The experimental environment is a Kubernetes cluster instrumented end to end, built on Azure Kubernetes Service as specified in the proposal, with a local Minikube cluster as a fallback for demonstration and for runs that do not require cloud-specific features. The instrumentation comprises: Falco for kernel-level runtime detection; Falcosidekick to route detections to the framework; the Kubernetes API server configured with an audit policy written for forensic value (Chapter 5); an ELK stack aggregating the audit log; and Velero for volume snapshots. The architecture is shown in Figure 5.1. Synthetic workloads generate realistic load, including a workload that mounts a persistent volume so that the volume-snapshot layer can be exercised.",
  ]),
  para([
    "Building the environment on both AKS and Minikube is itself a methodological choice. AKS is the realistic target and exercises the cloud-activity layer; Minikube is reproducible by any examiner on a laptop and does not incur cloud cost or depend on network access on the day of demonstration, which the proposal identified as a risk. Features unavailable on a given platform — the kubelet checkpoint endpoint is often disabled on managed services, and Minikube typically has no CSI snapshot driver — are handled by the framework degrading to a documented reduced capability rather than failing, so that both environments produce verifiable results.",
  ]),

  H2("3.4  Controlled attack scenarios"),
  para([
    "Six attack scenarios are used, each emulating a technique from the MITRE ATT&CK for Containers matrix ", { c: 10 }, " and each chosen to stress a different evidence layer. They are summarised in Table 3.2 and specified in full in Appendix B. Every scenario is a ", { b: "low-impact emulation" }, ": it generates the telemetry signature of an attack using ordinary system utilities and publicly documented techniques, uses no live malware, reaches no host outside the isolated cluster, and uses only synthetic data. This keeps the work within the ethical and legal bounds set out in §3.7.",
  ]),
  ...tbl([
    ["ID", "Scenario", "ATT&CK technique", "Layer stressed"],
    ["AS-01", "Interactive shell in container", "T1059.004 Unix Shell", "Runtime"],
    ["AS-02", "Service-account token read + API pivot", "T1552.001 / T1613", "Cluster context"],
    ["AS-03", "Fileless in-memory execution", "T1620 Reflective Loading", "Runtime (memory)"],
    ["AS-04", "Privileged pod creation", "T1610 / T1611", "Control-plane audit"],
    ["AS-05", "Cryptomining signature", "T1496 Resource Hijacking", "Runtime (network)"],
    ["AS-06", "Anti-forensic log wipe + forced delete", "T1070.002 / T1489", "All (the decisive test)"],
  ], [700, 3200, 2600, 1500], "Table 3.2  The six controlled attack scenarios and the evidence layer each is designed to stress."),
  para([
    "Scenario AS-03 (fileless execution) and AS-06 (forced deletion) are the two on which the contribution most directly turns. AS-03 isolates memory-resident evidence that exists in no filesystem; AS-06 attempts to destroy the pod with a zero grace period before any collector can reach it, directly attacking the termination-interposition mechanism. If interposition works, AS-06 produces a complete package; if it does not, it produces an empty one.",
  ]),

  H2("3.5  Experimental design and measurement"),
  ...figure("fig6_experiment.png", "Figure 3.1  The controlled experimental design. Each scenario is run under both conditions and scored by a condition-blind recovery scorer.", 560),
  para([
    "Each scenario is run under two conditions. In the ", { b: "control" }, " condition the framework runs in observe mode: it acquires on detection but does not hold the pod, reproducing the behaviour of the existing tools, which take no action to prevent termination. In the ", { b: "treatment" }, " condition the framework runs in finalizer mode, applying the termination hold. Running the same tool in two modes, rather than comparing against a different tool, isolates the effect of interposition specifically and holds everything else constant.",
  ]),
  para([
    "Each scenario-condition pair is replicated at least 30 times, the conventional minimum for reporting a distribution with a median and interquartile range rather than a single figure, and chosen because the acquisition latencies are not expected to be normally distributed. The primary dependent variable is the ", { b: "volatile-evidence recovery rate" }, ": the proportion of the artefacts that a scenario places at risk (those marked lost-on-termination) that are actually present in the sealed evidence package. Recovery is scored by a program that reads only the sealed packages and is blind to which condition produced each one, so that the scoring cannot favour the treatment. Secondary measurements are the detection-to-acquisition latency, the hold duration, and the integrity-verification outcome for every package.",
  ]),
  para([
    "The null hypothesis is that interposition makes no difference to the proportion of at-risk evidence recovered. Reporting all six scenarios, rather than only the two with the largest expected effect, guards against selecting on the outcome.",
  ]),

  H2("3.6  Validity"),
  para([
    { b: "Internal validity" }, " is protected by the two-condition design, which holds the tool, the cluster and the scenarios constant and varies only interposition, and by the condition-blind scorer, which removes the experimenter from the measurement. ",
    { b: "Construct validity" }, " — that the recovery rate measures what it should — is protected by requiring positive evidence of recovery (a marker string actually present in the package), so that a conservative error is the one that would understate rather than overstate the treatment's benefit. ",
    { b: "External validity" }, " is limited: a test double is used for the unit tests, and the experimental cluster, while realistic, is single-tenant and smaller than a production estate. These limits are returned to in Chapter 7.",
  ]),

  H2("3.7  Legal, social and ethical considerations"),
  para([
    "The project involves no human participants, no interviews or surveys, and no collection or processing of personal data; it uses synthetic data in a simulated environment, consistent with the ethical position approved in the proposal. The specific considerations are as follows.",
  ]),
  para([{ b: "Legal. " }, "Under the Computer Misuse Act 1990, all access is authorised because the investigator is the owner of the isolated experimental cluster; no system outside that cluster is accessed. The attack emulations use only general, publicly documented payloads confined to the deployed instance, and remain within the cloud provider's acceptable-use policy because activity is limited to the investigator's own subscription. No personal data is collected, so the Data Protection Act 2018 and UK GDPR are not engaged; synthetic data is used throughout. Open-source software is used under its licences, and any subscription software under a valid subscription or trial."]),
  para([{ b: "Social. " }, "The work is defensive and for research. It does not target any organisation or individual. Enhancing forensic soundness in evidence preservation is of public benefit. The attack emulations use only publicly documented techniques and introduce nothing that is not already in the public domain."]),
  para([{ b: "Ethical. " }, "No live malware is used; scenarios are based on low-impact, previously documented techniques chosen to generate telemetry rather than cause harm. The framework itself is designed to avoid ethical hazards of its own: it never acquires secret values, only their names and the fact of their exposure, so that an evidence package does not become a credential store; and it records its own activity and limitations honestly, without altering results. The entire process is documented for replication."]),
  pb(),
);

// =====================================================================
// CHAPTER 4 — EVALUATION OF EXISTING TOOLS
// =====================================================================
B(
  H1("4  Evaluation of Existing Tools"),
  para([
    "This chapter applies the FSR instrument of Chapter 3 to the container forensics tools identified in the proposal and the literature. The purpose is twofold: to establish the state of practice, and to identify precisely which requirements current tools fail, so that the framework of Chapter 5 can be designed to address them. The tools assessed are KubeForenSys, Velociraptor and the Falco/Sysdig native capture pattern. K8s-FACT is included in the same table in Chapter 6 so that it is held to the same criteria.",
  ]),
  para([
    { b: "A note on method. " }, "The scores below are a reasoned assessment based on each tool's published documentation and design as surveyed here. ",
    { hl: "Before the viva, re-run each tool against the experimental cluster and replace any documentation-based score with your own observation, citing your own screenshots — the proposal lists KubeForenSys and Velociraptor as tools to run, and a score you can demonstrate is far stronger than one read from documentation. The assessment file (experiments/evaluate/tool_assessments.yaml) records the current scores and justifications and is the place to make these updates." },
  ]),

  H2("4.1  KubeForenSys"),
  para([
    "KubeForenSys, from Invictus Incident Response, is an open-source tool for Azure Kubernetes Service that collects events, logs and RBAC changes into a timeline ", { c: 13 }, ". It is strong on the control-plane and identity layers and is purpose-built for AKS, which the proposal identified as the target platform. Its limitation for the present purpose is that it does not reach the pod runtime layer — it captures no process state, no memory and no writable-layer content — and it operates as a collection run rather than being triggered by, and synchronised to, a detection. It therefore scores Partial on completeness (FSR-1) and, most significantly, Absent on pre-termination capture (FSR-3): a pod destroyed before the collection run is simply absent from the timeline. This is the exact gap the project addresses.",
  ]),

  H2("4.2  Velociraptor"),
  para([
    "Velociraptor is a mature, widely used endpoint DFIR platform with container and cloud capabilities. Assessed for its container forensics capability specifically, it is the strongest of the surveyed tools: its artifact framework supports hunt-and-collect triggered by detections, it hashes collected artefacts, and its case-oriented workflow supports custody documentation. Its limitations are that its completeness for the orchestration layer (owner chain, RBAC, network policy) is less than a Kubernetes-native tool, and that it does not interpose on Kubernetes pod termination specifically — node-level live response can sometimes beat the reaping of an ephemeral pod, but it does not hold the pod open, so it scores Partial rather than Complete on FSR-3.",
  ]),

  H2("4.3  Falco / Sysdig native capture"),
  para([
    "Falco, with its capture and response integrations, represents the detection-and-response pattern the project's own trigger path builds upon, and work by Pellitteri and Chierici demonstrates automating container checkpointing from Falco detections ", { c: 14 }, ". Its system-call capture gives deep runtime visibility and its detection latency is excellent (FSR-2 Complete), which is why this project reuses it as the trigger. But it is a detection system, not a forensic acquisition system: it produces no chain-of-custody record (FSR-6 Absent), does not chain captures tamper-evidently (FSR-5 Absent), and — critically — checkpoint-on-detection without holding the pod still races a forced deletion, so it scores Partial on FSR-3.",
  ]),

  H2("4.4  Findings"),
  para([
    "Three findings emerge from the assessment, developed quantitatively in Chapter 6. First, ", { b: "no surveyed tool scores above Partial on FSR-3" }, " (pre-termination capture): this is a gap in the state of practice, not a shortcoming of any one tool, and it is the gap with the most serious consequence because a failure there is irreversible. Second, the tools are complementary rather than redundant — each covers layers the others miss — which confirms that completeness (FSR-1) requires acquiring the layers together, as the framework does. Third, forensic-soundness properties beyond basic hashing — tamper-evident sequencing, a standards-aligned chain of custody, and a self-recording audit trail of the tool's own actions — are weak or absent across the field, which is where a framework designed around those properties from the outset can make the largest difference.",
  ]),
  pb(),
);

// =====================================================================
// CHAPTER 5 — FRAMEWORK DESIGN AND IMPLEMENTATION
// =====================================================================
B(
  H1("5  Framework Design and Implementation"),
  para([
    "This chapter presents K8s-FACT: its architecture, the termination-interposition mechanism that is its principal contribution, the layered acquisition model, the integrity and chain-of-custody design, and the implementation and its testing. The design is driven throughout by the FSRs of Chapter 3 and by the gaps identified in Chapter 4.",
  ]),

  H2("5.1  Architecture overview"),
  ...figure("fig2_architecture.png", "Figure 5.1  K8s-FACT system architecture. Detection flows from Falco through Falcosidekick to the collector, which reads and holds the target pod, writes sealed packages to the evidence store, and queries the audit backend. The verifier runs outside the cluster with no cluster access.", 600),
  para([
    "Figure 5.1 shows the architecture. Detection is performed by Falco, whose alerts are routed by Falcosidekick to the K8s-FACT collector over an authenticated webhook. The collector comprises four components: a ", { b: "trigger evaluator" }, " that applies policy to decide whether a detection warrants acquisition; a ", { b: "termination interposer" }, " that holds the target pod open; an ", { b: "acquisition orchestrator" }, " that collects the evidence layers in volatility order; and an ", { b: "integrity and custody" }, " subsystem that seals each package. Sealed packages are written to an evidence store — a persistent volume locally, or write-once-read-many object storage on AKS — and an independent verifier, which needs no cluster access, re-checks their integrity afterwards.",
  ]),
  para([
    "Two architectural decisions follow from Chapter 4. Detection and acquisition are ", { b: "decoupled" }, ": the webhook returns immediately and acquisition proceeds on a worker thread, so that a burst of detections during an attack does not queue behind slow acquisitions and arrive after the pods they concern are gone. And the ", { b: "verifier is separable" }, " from the collector, importing only the integrity code and needing no cluster connection, because a verification result carries weight only if it can be produced by someone other than the party that produced the evidence.",
  ]),

  H2("5.2  Termination interposition"),
  para([
    "The central contribution is the mechanism that defeats the race of Figure 2.1. K8s-FACT uses a Kubernetes ", { b: "finalizer" }, ". When a finalizer is present in a pod's metadata, the API server will not remove the object: a ", { code: "DELETE" }, " sets a deletion timestamp and then blocks until every finalizer is removed. On detection, the interposer adds an evidence-preservation finalizer to the target pod; the pod object therefore persists across acquisition, and once acquisition completes the finalizer is removed and deletion proceeds.",
  ]),
  para([
    "The behaviour must be stated precisely, because it determines what the technique preserves. The finalizer holds the ", { b: "pod object" }, " in the API server indefinitely, so descriptor, status, owner-chain and event evidence remain acquirable for the duration of the hold. It does ", { b: "not" }, " keep the containers running: the kubelet begins graceful shutdown as soon as the deletion timestamp is set, and the grace period runs independently. The finalizer therefore reliably preserves control-plane evidence, and preserves runtime evidence within the grace period. This is an honest limitation, and the framework addresses it in two ways: it sizes the volatile collectors' deadlines to fit inside the grace period, and — because acquisition is triggered by detection rather than by deletion — in the common case acquisition begins before any deletion is requested, with the finalizer serving as insurance against a deletion arriving mid-acquisition.",
  ]),
  para([
    { b: "Safety. " }, "An abandoned finalizer makes a pod permanently undeletable, which would stall a deployment rollout or wedge a node drain. Four controls make the technique safe to deploy: a bounded maximum hold; a watchdog that reaps finalizers whose acquisition is no longer live; an opt-out label so that workloads that must never be delayed cannot be; and release of the finalizer in a ", { code: "finally" }, " block so that even a collector crash releases the hold. A startup sweep additionally reaps any finalizer left by a previous, crashed instance. These controls are tested directly (§5.6).",
  ]),

  H2("5.3  The acquisition sequence"),
  ...figure("fig3_sequence.png", "Figure 5.2  The acquisition sequence. The hold is applied before any collector runs and released before sealing, which involves no cluster interaction.", 600),
  para([
    "Figure 5.2 shows the sequence. The hold is applied ", { i: "before" }, " any collector runs, so that a deletion arriving during the first collection is already opposed; the one extra API round-trip this costs is cheaper than the evidence it protects. The hold is released ", { i: "before" }, " sealing, because sealing — hashing, Merkle-tree construction and manifest writing — touches no cluster state, and holding the pod through it would extend the hold, the one component with operational risk, for no evidential benefit. Every collector outcome, including skips and failures, is written to the custody ledger as it happens.",
  ]),

  H2("5.4  The layered acquisition model"),
  ...figure("fig4_layers.png", "Figure 5.3  The layered evidence model. Layers are acquired most-volatile first, per ISO/IEC 27037 §6.8; the three volatile layers are those lost on termination.", 500),
  para([
    "Chapter 4 established that completeness requires acquiring the evidence layers together. Figure 5.3 shows the seven layers, acquired in volatility order as ISO/IEC 27037 requires ", { c: 2 }, ". The most volatile layer, pod runtime, is acquired first and under the tightest deadline, because every second it spends is a second the remaining collectors lose. It attempts memory acquisition via the kubelet checkpoint endpoint — the only route that captures the fileless activity of scenario AS-03 — and records the outcome of every attempt, including the reason for any failure, so that the absence of a memory artefact is explained rather than unexplained. The less volatile layers follow, down to the control-plane audit and cloud-activity layers, which persist and are acquired as a time window around the detection.",
  ]),
  para([
    "Each collector is bounded, self-reporting and non-mutating. It returns by its deadline with whatever it has, recording any truncation; it records what it could not acquire and why; and it alters no cluster state. The one deliberate exception is the finalizer, which is recorded in the manifest as a known perturbation, in keeping with McKemmish's requirement that a sound process identify the errors it introduces ", { c: 1 }, ". A recurring design choice across collectors is that ", { b: "absence is recorded as evidence" }, ": when a pod has already been destroyed, the collector writes a structured record of that fact rather than silently producing nothing, so that 'nothing was captured' is distinguished from 'nothing existed to capture'.",
  ]),

  H2("5.5  Integrity and chain of custody"),
  ...figure("fig5_integrity.png", "Figure 5.4  The tamper-evident evidence structure: per-package Merkle tree, cross-package hash chain, and the append-only custody ledger.", 600),
  para([
    "Figure 5.4 shows the three integrity mechanisms. Within a package, every artefact is SHA-256 hashed ", { b: "at the point of collection" }, " — as it is streamed to the store, over the plaintext bytes — and the per-artefact digests are combined into a Merkle tree whose root commits to the whole evidence set (FSR-4, FSR-5). Across packages, each manifest embeds the digest of its predecessor, forming a hash chain, so that removing or altering any package is detectable (FSR-5). SHA-256 is used rather than MD5 or SHA-1 because the latter have practical collision attacks that would give opposing counsel a straightforward route to challenging integrity.",
  ]),
  para([
    "The chain-of-custody ledger (FSR-6) is the framework's answer to the objection that an automated acquisition has no human custodian. It is append-only and hash-chained, so retrospective edits are detectable; it records the authority under which each action was taken, not merely that the action occurred; and it records failures and refusals as well as successes, because a record containing only successes is weak evidence of completeness. The ledger is a plain JSONL file, readable with standard tools, which supports the transparency criterion ", { c: 1 }, ". Every acquisition is covered by entries spanning the ISO/IEC 27037 handling activities, which the verifier checks for completeness.",
  ]),

  H2("5.6  Implementation and testing"),
  para([
    "K8s-FACT is implemented in Python, deployed as a single-replica Deployment running as a non-root user with a read-only root filesystem and the minimum RBAC permissions it needs — notably, patch access scoped to the ", { code: "pods/finalizers" }, " subresource alone, and no access to secret values. It is packaged as a distroless container image. The accompanying repository contains the deployment manifests, the Falco and audit-policy configuration, the experimental harness and the verifier.",
  ]),
  para([
    "Correctness is established by an automated test suite of over one hundred tests. ",
    { hl: "Run `python -m pytest -q` and report the exact pass count and coverage in this paragraph." },
    " The suite includes adversarial integrity tests that perform actual tampering — flipping a bit in an artefact, removing a package from the chain, editing a ledger entry — and assert that verification detects each, so that the tamper-evidence claims are tested rather than merely asserted. The end-to-end tests run the full acquisition against an in-memory Kubernetes test double, including the decisive case in which a pod is destroyed mid-acquisition, and the control case in which observe mode loses the evidence that finalizer mode preserves — the experiment of Chapter 6 reproduced deterministically as a test.",
  ]),
  para([
    { b: "Two defects found during development" }, " are worth recording as evidence of the testing's value. An offline run of the full pipeline revealed that compressed artefacts failed verification, because the manifest stored the plaintext digest while the verifier was hashing the compressed container; and that a corrupted compressed artefact caused the verifier to raise rather than report a finding. Both were fixed and a regression test added for each. ",
    { hl: "If you make further changes, note any additional defects found and fixed here — examiners value an honest account of the testing process." },
  ]),
  pb(),
);

// =====================================================================
// CHAPTER 6 — RESULTS AND ANALYSIS
// =====================================================================
B(
  H1("6  Results and Analysis"),
  para([
    "This chapter reports the evaluation in two parts: the comparative FSR assessment, which is complete, and the controlled experiment, whose quantitative results come from the student's own runs. The chapter is written so that the experimental tables and figures have a fixed shape; running the harness produces exactly the numbers that drop into them.",
  ]),

  H2("6.1  Comparative forensic-soundness assessment"),
  para([
    "Table 6.1 is the FSR matrix across all four tools, produced by the scoring instrument from the assessment file. ",
    { hl: "Regenerate this table after any score changes with:  python -m k8sfact.cli evaluate experiments/evaluate/tool_assessments.yaml  — then paste the updated scores and totals below." },
  ]),
  ...tbl([
    ["FSR", "K8s-FACT", "Velociraptor", "Falco capture", "KubeForenSys"],
    ["FSR-1 Completeness", "3", "2", "2", "1"],
    ["FSR-2 Proximity", "2", "2", "3", "1"],
    [{t:"FSR-3 Pre-termination",b:true}, {t:"3",fill:"D8ECE2",b:true}, {t:"1",fill:"F3DDE0"}, {t:"1",fill:"F3DDE0"}, {t:"0",fill:"F3DDE0"}],
    ["FSR-4 Integrity at source", "3", "2", "1", "1"],
    ["FSR-5 Tamper-evidence", "3", "1", "0", "0"],
    ["FSR-6 Chain of custody", "3", "2", "0", "1"],
    ["FSR-7 Repeatability", "3", "2", "2", "2"],
    ["FSR-8 Auditability", "3", "2", "2", "2"],
    ["FSR-9 Least intrusive", "2", "2", "2", "2"],
    ["FSR-10 Defensibility", "3", "2", "1", "1"],
    [{t:"Raw total /30",b:true}, {t:"28",b:true}, {t:"18",b:true}, {t:"14",b:true}, {t:"11",b:true}],
    [{t:"Weighted %",b:true}, {t:"95%",b:true}, {t:"59%",b:true}, {t:"43%",b:true}, {t:"33%",b:true}],
  ], [2500, 1620, 1620, 1620, 1620], "Table 6.1  Forensic Soundness Requirement scores (0 Absent – 3 Complete). FSR-3, the pre-termination row, is highlighted: no existing tool scores above Partial, and only K8s-FACT scores Complete."),
  para([
    "Two observations the data supports. No existing tool scores above Partial on FSR-3, confirming the Chapter 4 finding that pre-termination capture is a field-wide gap; and the ranking by weighted score places K8s-FACT highest, with the margin concentrated in exactly the irreversible-failure requirements (FSR-3, FSR-5) where the existing tools are weakest. ",
    { hl: "If you adjust any scores after running the tools yourself, update both the table and these two sentences so they remain consistent with the numbers." },
  ]),

  H2("6.2  Experimental results: evidence recovery"),
  para([
    "The controlled experiment measures the effect of termination interposition on evidence recovery, across the six scenarios and two conditions of Chapter 3, scored by the condition-blind recovery scorer. ",
    { hl: "Run the experiment and the scorer (see the implementation guide, §9), then complete Table 6.2 and Figure 6.1 below." },
  ]),
  ...insert("Table 6.2 — volatile-evidence recovery rate by scenario and condition", [
    "For each scenario, report the mean (and IQR) volatile-recovery rate over 30 replications, for control (observe) and treatment (finalizer) conditions.",
    "Columns: Scenario | Control mean % (IQR) | Treatment mean % (IQR) | Lift (pp) | FSR-3 asserted rate (treatment).",
    "Produce the numbers with:  python experiments/evaluate/score_recovery.py --scenarios experiments/attacks/scenarios.yaml --evidence-root <runs> --scenario-id AS-0x --condition treatment --json",
    "Expected shape of result: treatment recovery materially higher than control for AS-01..AS-04 and AS-06; AS-05 (long-running) the smallest difference.",
  ]),
  ...insert("Figure 6.1 — grouped bar chart of recovery rate, control vs treatment, per scenario", [
    "Plot the control and treatment volatile-recovery means side by side for each of the six scenarios, with error bars for the IQR.",
    "The decisive visual is AS-06: near-zero under control (forced deletion destroys the pod) versus high under treatment (the finalizer holds it).",
  ]),
  para([
    { hl: "After inserting Table 6.2, write 2–3 paragraphs here interpreting the numbers: state the measured lift for AS-06 and AS-03 specifically, relate the AS-03 result to whether the kubelet checkpoint route was available on your cluster (if it was not, say so and note that memory recovery was consequently limited — this is an honest and defensible finding, not a failure), and report whether the FSR-3 self-assertion rate matches the measured recovery." },
  ]),

  H2("6.3  Acquisition latency and overhead"),
  para([
    "The framework records the detection-to-acquisition latency, the hold duration and the per-acquisition wall-clock time, exposed at the collector's metrics endpoint. ",
    { hl: "Report these from your runs in Table 6.3." },
  ]),
  ...insert("Table 6.3 — timing and overhead", [
    "Columns: Metric | Median | p95 | Max.  Rows: detection-to-receipt latency (ms); hold duration (ms); total acquisition time (ms); artefacts per acquisition.",
    "Source: the collector /stats endpoint, or  k8sfact summarise <evidence-root> --json.",
    "Discuss the hold duration against the configured maximum (default 90 s) and the pods' grace periods: the argument is that the hold is short and bounded (FSR-9), so interposition is operationally acceptable.",
  ]),

  H2("6.4  Integrity verification"),
  para([
    "Every sealed package is verified by the independent verifier. ",
    { hl: "Report the verification outcome across all runs here: the number of packages verified, that all intact packages passed, that the chain and custody ledger verified, and the result of the deliberate tamper test (that a single altered byte is detected). Produce with:  k8sfact verify <evidence-root> --json" },
  ]),
  para([
    "The adversarial integrity tests in the test suite already establish that tampering is detected in the controlled case; this section reports that the property holds across the experimental corpus. ",
    { hl: "State the pass count and that no false positives or false negatives were observed in verification (or report any that were)." },
  ]),
  pb(),

// =====================================================================
// CHAPTER 7 — CRITICAL EVALUATION
// =====================================================================
  H1("7  Critical Evaluation"),

  H2("7.1  Evaluation against the objectives"),
  para([
    "The six objectives of §1.3 are met as follows. Objectives 1 and 3 — researching the domain and evaluating existing approaches — are addressed by Chapters 2 and 4 and the FSR instrument. Objective 2 — building the instrumented environment — is addressed by the architecture of Chapter 5 and its deployment manifests. Objective 4 — deriving forensic-soundness requirements and developing a framework addressing the deficiencies — is the core of Chapters 3 and 5 and the implemented artefact. Objective 5 — critically evaluating the implementation against existing tools — is Chapter 6 and this chapter. Objective 6 — the final report and artefacts — is this document and the accompanying repository.",
  ]),

  H2("7.2  Strengths"),
  bullet([T("The contribution is specific and testable. ", {bold:true}), T("Termination interposition is a concrete mechanism whose effect is isolated by the two-condition experiment, rather than a general claim of improvement.", {})]),
  bullet([T("Forensic soundness is designed in, not added on. ", {bold:true}), T("Integrity at source, tamper-evident chaining and a standards-aligned custody record are structural properties of the evidence format, verified independently.", {})]),
  bullet([T("The tool is honest about its limits. ", {bold:true}), T("It records gaps, failures and the one perturbation it introduces, which is itself a forensic-soundness property (McKemmish's error-identification criterion).", {})]),
  bullet([T("It is deployable, not only demonstrable. ", {bold:true}), T("The safety controls around the finalizer, the least-privilege RBAC and the graceful-degradation behaviour mean the design could run on a real cluster, not only in a test.", {})]),

  H2("7.3  Limitations"),
  para([{ b: "Runtime evidence depends on the grace period. " }, "The finalizer preserves the pod object indefinitely but not the running containers; memory-resident evidence is recoverable only within the grace period and only where the kubelet checkpoint endpoint is enabled, which managed services often disable. Where it is unavailable, memory-resident activity is outside the acquired evidence, and the framework records this rather than concealing it."]),
  para([{ b: "Single replica. " }, "The collector holds cooldown and chain state in memory and runs as a single replica; horizontal scaling would require externalising that state. For the experimental scale this is acceptable, but a production estate with very high detection volume could saturate it, in which case the bounded queue sheds load and records the dropped triggers rather than failing silently."]),
  para([{ b: "Experimental scale and the test double. " }, "The unit tests use an in-memory Kubernetes double, which establishes that the orchestration logic is correct but not that it behaves identically against every real API-server version; and the experimental cluster is single-tenant and smaller than production. The AKS and Minikube runs mitigate but do not eliminate this."]),
  para([{ b: "The comparative scores are partly documentation-based. " }, "Where the existing tools were not run directly, their scores rest on published documentation and may understate current capability, as the tools are actively developed. ", { hl: "Strengthen this by running KubeForenSys and Velociraptor yourself and citing your observations, as noted in Chapter 4." }]),

  H2("7.4  Future work"),
  bullet([T("Integrate CRIU incremental snapshot chains (after Stoyanov et al. [5]) as a first-class runtime collector, to strengthen memory acquisition where the kubelet endpoint is available.", {})]),
  bullet([T("Externalise collector state to support a highly available, multi-replica deployment.", {})]),
  bullet([T("Extend the cloud-activity layer to AWS and GCP, and add a signing step (e.g. a transparency log or an HSM-backed signature) to strengthen FSR-5 beyond hash-chaining to non-repudiation.", {})]),
  bullet([T("Automate the analysis phase — correlating the acquired layers into a single incident timeline — which this project deliberately placed out of scope.", {})]),
  pb(),

// =====================================================================
// CHAPTER 8 — CONCLUSION
// =====================================================================
  H1("8  Conclusion"),
  para([
    "This dissertation addressed a specific and consequential problem: that the ephemerality which makes Kubernetes efficient destroys the evidence an investigation depends on, most severely for the memory-resident activity that leaves no trace on disk. It showed that existing tools, however capable in other respects, share a field-wide gap — none interposes on pod termination to prevent the loss — and that this gap is the one whose consequence is irreversible.",
  ]),
  para([
    "It then designed, implemented and evaluated K8s-FACT, a framework that treats detection as the trigger for a bounded, forensically sound acquisition completed before the pod is destroyed. The principal contribution, termination interposition via a Kubernetes finalizer, holds the pod object open across acquisition while the layered collectors capture evidence in volatility order and bind it into a tamper-evident, chain-of-custody-complete package. The framework was held to the same ten forensic-soundness requirements as the existing tools, and ", { hl: "the experimental results in Chapter 6 measure the effect of interposition on evidence recovery." },
  ]),
  para([
    "The work demonstrates that the ephemeral-evidence problem is not an inherent barrier to container forensics but a timing problem with a timing solution: if acquisition can be synchronised to detection and the destruction of the pod can be briefly and safely deferred, the evidence that current practice loses can be preserved, and preserved in a form that is sound by the standards' own criteria.",
  ]),
  pb(),
);

// =====================================================================
// REFERENCES
// =====================================================================
const refs = [
  "McKemmish, R. (2008) 'When is Digital Evidence Forensically Sound?', in Advances in Digital Forensics IV, IFIP Vol. 285. Boston: Springer, pp. 3–15.",
  "ISO/IEC (2012) ISO/IEC 27037:2012 Information technology — Security techniques — Guidelines for identification, collection, acquisition and preservation of digital evidence. Geneva: International Organization for Standardization.",
  "Souppaya, M., Morello, J. and Scarfone, K. (2017) Application Container Security Guide. NIST Special Publication 800-190. Gaithersburg, MD: National Institute of Standards and Technology. doi:10.6028/NIST.SP.800-190.",
  "Herman, M., Iorga, M., Salim, A.M., Jackson, R., Hurst, M., Leo, R., Lee, R., Landreville, N., Mishra, A.K., Wang, Y. and Sardinas, R. (2020) NIST Cloud Computing Forensic Science Challenges. NIST Interagency Report 8006. Gaithersburg, MD: NIST. doi:10.6028/NIST.IR.8006.",
  "Stoyanov, R., Goldoni, L., Reber, A., Hargreaves, C. and Bruno, R. (2026) 'Forensic Analysis of Container Snapshot Chains for Post-Event Reconstruction', Proceedings of the DFRWS USA 2026.",
  "Schmid, K., Freiling, F. and Bayreuther, K. (2025) 'Limits to the Forensic Analysis of Container Applications in Cloud Environments', ACM / IMF 2025. doi:10.1145/3765629.",
  "Gharaibeh, M. et al. (2024) \"Don't, Stop, Drop, Pause: Forensics of CONtainer CheckPOINTs (ConPoint)\", Proceedings of the 19th International Conference on Availability, Reliability and Security (ARES 2024). Vienna: ACM.",
  "Ottmann, J., Breitinger, F. and Freiling, F. (2022) 'Defining Atomicity (and Integrity) for Snapshots of Storage in Forensic Computing', Proceedings of DFRWS EU 2022. Oxford.",
  "National Security Agency and Cybersecurity and Infrastructure Security Agency (2022) Kubernetes Hardening Guidance, Version 1.2. Cybersecurity Technical Report. Fort Meade, MD: NSA/CISA.",
  "MITRE (2021–) ATT&CK for Containers Matrix. The MITRE Corporation. Available at: https://attack.mitre.org/matrices/enterprise/containers/.",
  "Vömel, S. and Freiling, F. (2012) 'Correctness, atomicity, and integrity: Defining criteria for forensically-sound memory acquisition', Digital Investigation, 9(2), pp. 125–137.",
  "Mohammed, I., Liu, Q. and Shashidhar, N. (2025) 'Forensic Sufficiency in Ephemeral Kubernetes: A Controlled Multi-Layer Telemetry Study Under Workload Scaling and Active Tampering'. SSRN working paper.",
  "Invictus Incident Response (2025) KubeForenSys Documentation. Available at: https://kubeforensys.readthedocs.io/.",
  "Pellitteri, A. and Chierici, L. (2024) 'CSI Forensics: Unravelling Kubernetes Crime Scenes', Sysdig. Available at: https://sysdig.com/blog/csi-forensics-unraveling-kubernetes-crime-scenes.",
  "Elie, L. (2024) Optimising Digital Forensics Investigations in Containers as a Service Environments. MSc thesis. National College of Ireland.",
];
B(H1("References"));
refs.forEach((r, i) => B(new Paragraph({
  spacing: { after: 110, line: 264 }, indent: { left: 420, hanging: 420 },
  children: [new TextRun({ text: `[${i + 1}]  `, size: 21, font: "Calibri", color: ACCENT, bold: true }), new TextRun({ text: r, size: 21, font: "Calibri" })],
})));
B(pb());

// =====================================================================
// APPENDICES
// =====================================================================
B(
  H1("Appendix A  Project Schedule and Gantt Chart"),
  para([{ hl: "Insert your Gantt chart here (from the proposal, updated to reflect the actual timeline). The schedule below is carried from the proposal for reference." }]),
  ...tbl([
    ["Weeks", "Description", "Hours"],
    ["1–10", "Research project topic and understand the domain", "150"],
    ["10–15", "Literature review and existing-tools review", "80"],
    ["15–25", "Environment and simulation build", "160"],
    ["25–30", "Controlled attack simulation", "75"],
    ["30–33", "Forensic-soundness framework implementation", "45"],
    ["33–35", "Critical evaluation against existing tools", "30"],
    ["35–38", "Final report and artefact compilation", "60"],
    [{t:"Total",b:true}, {t:"38 weeks",b:true}, {t:"600",b:true}],
  ], [1400, 5100, 1500], "Table A.1  Project schedule (600 hours over 38 weeks), from the approved proposal."),
  pb(),

  H1("Appendix B  Controlled Attack Scenarios"),
  para([
    "The six scenarios are specified in full, machine-readable form in the repository at ",
    { code: "experiments/attacks/scenarios.yaml" },
    ", including for each: the ATT&CK technique, the expected Falco rules, the emulation method, the specific evidence placed at risk and whether it is lost on termination, the measurements taken, and the teardown. Each scenario is a low-impact emulation using publicly documented techniques, no live malware, and only synthetic data in the isolated cluster, as set out in §3.7. ",
    { hl: "Reproduce the key fields of scenarios.yaml here as a table, or include the file as a labelled appendix, per your programme's preference." },
  ]),
  pb(),

  H1("Appendix C  Source Code and Artefacts"),
  para([{ b: "The complete source repository accompanies this dissertation." }, " Its structure is:"]),
  bullet([{ code: "src/k8sfact/" }, T("  — the framework: integrity, custody, config, store, triggers, collectors, termination interposer, orchestrator, server, verifier, evaluation, CLI.", {})]),
  bullet([{ code: "tests/" }, T("  — the automated test suite, including the in-memory cluster double and the adversarial integrity tests.", {})]),
  bullet([{ code: "deploy/" }, T("  — Kubernetes manifests, RBAC, Falco/Falcosidekick values, and the API-server audit policy.", {})]),
  bullet([{ code: "experiments/" }, T("  — the attack scenario definitions, the evidence-recovery scorer, the comparative-assessment data, and the offline pipeline demonstration.", {})]),
  bullet([{ code: "docs/" }, T("  — the diagram sources, this report, and the implementation guide.", {})]),
  para([{ hl: "State the repository URL or the submission filename here, and the commit hash or version tag you are submitting." }]),
  para([
    { b: "Reproducing the core result offline. " }, "The full acquisition-to-verification pipeline can be demonstrated without a cluster by running ",
    { code: "python experiments/demo_offline.py" }, ", which performs several acquisitions against the in-memory cluster double, verifies the chain and custody ledger, and demonstrates tamper detection. This is a correctness demonstration, not an experimental result.",
  ]),
);

// =====================================================================
// DOCUMENT ASSEMBLY
// =====================================================================
const doc = new Document({
  creator: "K8s-FACT dissertation",
  title: "A Digital Forensics Framework for Investigating Security Incidents in Containerised Cloud Environments",
  styles: {
    default: {
      document: { run: { font: "Calibri", size: 22, color: INK } },
      title: { run: { font: "Calibri", size: 40, bold: true, color: INK }, paragraph: { spacing: { before: 0, after: 240 } } },
      heading1: { run: { font: "Calibri", size: 30, bold: true, color: ACCENT }, paragraph: { spacing: { before: 300, after: 150 }, keepNext: true, outlineLevel: 0 } },
      heading2: { run: { font: "Calibri", size: 25, bold: true, color: INK }, paragraph: { spacing: { before: 220, after: 110 }, keepNext: true, outlineLevel: 1 } },
      heading3: { run: { font: "Calibri", size: 22, bold: true, color: "33334D" }, paragraph: { spacing: { before: 160, after: 90 }, keepNext: true, outlineLevel: 2 } },
    },
  },
  numbering: {
    config: [
      { reference: "obj", levels: [{ level: 0, format: "decimal", text: "%1.", alignment: AlignmentType.START, style: { paragraph: { indent: { left: 620, hanging: 320 } } } }] },
    ],
  },
  sections: [{
    properties: { page: { size: { width: 11906, height: 16838 }, margin: { top: 1134, bottom: 1134, left: 1418, right: 1134 } } },
    headers: { default: new Header({ children: [new Paragraph({ alignment: AlignmentType.RIGHT, spacing: { after: 0 }, border: { bottom: { color: "CCCCCC", space: 4, style: "single", size: 4 } }, children: [new TextRun({ text: "K8s-FACT — MSc Dissertation, University of Greenwich", size: 16, font: "Calibri", color: MUTE })] })] }) },
    footers: { default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ children: ["Page ", PageNumber.CURRENT, " of ", PageNumber.TOTAL_PAGES], size: 16, font: "Calibri", color: MUTE })] })] }) },
    children: body,
  }],
});

Packer.toBuffer(doc).then((buf) => {
  const out = path.resolve(__dirname, "K8s-FACT_Dissertation_Report.docx");
  fs.writeFileSync(out, buf);
  console.log("WROTE", out, buf.length, "bytes");
}).catch((e) => { console.error("BUILD FAILED:", e); process.exit(1); });
