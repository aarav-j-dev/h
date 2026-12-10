#!/usr/bin/env python3
"""
Diagram generator for the K8s-FACT dissertation.

Produces the figures as standalone SVG files that embed cleanly in the report
and the guide. SVG is used rather than a drawing tool so the figures are
regenerable and version-controlled: a change to the design is a change to this
file and a re-run, not a manual redraw. Each figure function returns an SVG
string; ``main`` writes them all.

The palette and type are deliberately restrained — a near-monochrome scheme with
one accent — because a forensic document should look sober, and because it must
remain legible when printed in greyscale for examination.
"""

from __future__ import annotations

import html
from pathlib import Path

# ---- shared style -----------------------------------------------------

INK = "#1a1a2e"
MUTE = "#5b5b74"
LINE = "#8a8aa0"
ACCENT = "#1f5673"        # the one accent: the tool and its actions
ACCENT_SOFT = "#dce8ef"
WARN = "#9c3848"          # evidence loss / the problem
WARN_SOFT = "#f3dde0"
GOOD = "#2d6a4f"
GOOD_SOFT = "#d8ece2"
PAPER = "#ffffff"
PANEL = "#f6f6f9"

FONT = "font-family='Segoe UI, Helvetica, Arial, sans-serif'"


def _esc(text: str) -> str:
    return html.escape(text, quote=True)


def box(x, y, w, h, *, fill=PAPER, stroke=LINE, rx=6, sw=1.5, dash=""):
    d = f" stroke-dasharray='{dash}'" if dash else ""
    return f"<rect x='{x}' y='{y}' width='{w}' height='{h}' rx='{rx}' fill='{fill}' stroke='{stroke}' stroke-width='{sw}'{d}/>"


def text(x, y, s, *, size=13, fill=INK, weight="normal", anchor="start", italic=False):
    st = " font-style='italic'" if italic else ""
    return (f"<text x='{x}' y='{y}' {FONT} font-size='{size}' fill='{fill}' "
            f"font-weight='{weight}' text-anchor='{anchor}'{st}>{_esc(s)}</text>")


def multiline(x, y, lines, *, size=12, fill=INK, weight="normal", anchor="start", lh=16):
    out = []
    for i, line in enumerate(lines):
        out.append(text(x, y + i * lh, line, size=size, fill=fill, weight=weight, anchor=anchor))
    return "".join(out)


def arrow(x1, y1, x2, y2, *, stroke=INK, sw=1.8, dash="", label="", label_dy=-6, label_fill=MUTE):
    d = f" stroke-dasharray='{dash}'" if dash else ""
    body = (f"<line x1='{x1}' y1='{y1}' x2='{x2}' y2='{y2}' stroke='{stroke}' "
            f"stroke-width='{sw}' marker-end='url(#arrow)'{d}/>")
    if label:
        mx, my = (x1 + x2) / 2, (y1 + y2) / 2 + label_dy
        body += text(mx, my, label, size=11, fill=label_fill, anchor="middle")
    return body


def defs():
    return (
        "<defs>"
        "<marker id='arrow' viewBox='0 0 10 10' refX='9' refY='5' markerWidth='7' markerHeight='7' orient='auto-start-reverse'>"
        f"<path d='M 0 0 L 10 5 L 0 10 z' fill='{INK}'/></marker>"
        "<marker id='arrowAccent' viewBox='0 0 10 10' refX='9' refY='5' markerWidth='7' markerHeight='7' orient='auto-start-reverse'>"
        f"<path d='M 0 0 L 10 5 L 0 10 z' fill='{ACCENT}'/></marker>"
        "<marker id='arrowWarn' viewBox='0 0 10 10' refX='9' refY='5' markerWidth='7' markerHeight='7' orient='auto-start-reverse'>"
        f"<path d='M 0 0 L 10 5 L 0 10 z' fill='{WARN}'/></marker>"
        "</defs>"
    )


def svg(width, height, body, title):
    return (
        f"<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 {width} {height}' "
        f"width='{width}' height='{height}' role='img' aria-label='{_esc(title)}'>"
        f"<rect width='{width}' height='{height}' fill='{PAPER}'/>"
        f"{defs()}{body}</svg>"
    )


# ======================================================================
# Figure 1 — The problem: ephemeral evidence loss
# ======================================================================

def fig_problem() -> str:
    W, H = 1180, 600
    b = [text(W / 2, 34, "Figure 2.1  The ephemeral evidence problem in containerised environments",
              size=16, weight="bold", anchor="middle")]
    b.append(text(W / 2, 56, "Why detection alone does not preserve evidence when a pod is terminated",
                  size=12, fill=MUTE, anchor="middle"))

    # Shared horizontal coordinate system: both the timeline and the bands below
    # use these same x positions, so the figure's vertical alignment is truthful.
    # A label gutter (70..330) is reserved on the left for the band row labels, so
    # t0 — where evidence first exists and the bands begin — starts past it.
    T0, T1, T2, T3, T4 = 350, 520, 690, 870, 1030
    label_left = 70           # left margin for the band row labels
    track_left = T0           # bands begin at t0 (attack), where evidence first exists
    ax_y = 150

    b.append(f"<line x1='{label_left}' y1='{ax_y}' x2='{W-40}' y2='{ax_y}' stroke='{LINE}' stroke-width='2' marker-end='url(#arrow)'/>")
    b.append(text(W - 40, ax_y - 12, "time", size=12, fill=MUTE, anchor="end"))

    events = [
        (T0, "t0", "Attack executes", "shell spawned,\npayload in memory", INK),
        (T1, "t1", "Falco detects", "rule fires,\nalert emitted", ACCENT),
        (T2, "t2", "Termination\nrequested", "DELETE received\nor autoscaler acts", WARN),
        (T3, "t3", "Grace period ends", "containers killed,\nmemory + FS gone", WARN),
        (T4, "t4", "Investigator\narrives", "pod object\nalready deleted", WARN),
    ]
    for x, t, head, sub, col in events:
        b.append(f"<circle cx='{x}' cy='{ax_y}' r='6' fill='{col}'/>")
        # faint vertical guide so the eye can connect a marker to the bands below
        b.append(f"<line x1='{x}' y1='{ax_y+8}' x2='{x}' y2='520' stroke='{LINE}' stroke-width='0.8' stroke-dasharray='2 5' opacity='0.5'/>")
        b.append(text(x, ax_y - 18, t, size=12, weight="bold", fill=col, anchor="middle"))
        b.append(multiline(x, ax_y + 28, head.split("\n"), size=12, weight="bold", anchor="middle", lh=15))
        base = ax_y + 28 + 15 * len(head.split("\n")) + 4
        b.append(multiline(x, base, sub.split("\n"), size=10, fill=MUTE, anchor="middle", lh=13))

    # The loss-window annotation, placed BELOW the axis in the clear band between
    # the event sub-labels and the availability section, spanning t2..t3.
    win_y = 300
    b.append(box(T2, win_y, T3 - T2, 26, fill=WARN_SOFT, stroke=WARN, rx=4, sw=1.4))
    b.append(text((T2 + T3) / 2, win_y + 17, "evidence lost here", size=10.5, fill=WARN, anchor="middle", weight="bold"))

    # Evidence-availability bands, aligned to the timeline coordinates above.
    band_y = 360
    b.append(text(label_left, band_y - 14, "Evidence availability over the same interval", size=13, weight="bold"))

    rows = [
        ("Process memory (fileless payload)", T3, WARN_SOFT, WARN, "destroyed at t3"),
        ("Writable container layer", T3, WARN_SOFT, WARN, "destroyed at t3"),
        ("Container logs (in-container)", T3, WARN_SOFT, WARN, "lost with container"),
        ("Pod object / descriptor", T4, WARN_SOFT, WARN, "removed at t4"),
        ("Control-plane audit record", W - 60, GOOD_SOFT, GOOD, "persists"),
    ]
    ry = band_y + 6
    for label, x_end, fill, stroke, note in rows:
        b.append(text(label_left, ry + 15, label, size=11))
        b.append(box(track_left, ry + 2, x_end - track_left, 20, fill=fill, stroke=stroke, rx=3, sw=1.2))
        if x_end < W - 150:
            b.append(text(x_end + 8, ry + 16, note, size=10, fill=stroke, anchor="start"))
        else:
            b.append(text(x_end - 10, ry + 16, note, size=10, fill=stroke, anchor="end", weight="bold"))
        ry += 30

    return svg(W, H, "".join(b), "The ephemeral evidence problem")


# ======================================================================
# Figure 2 — System architecture
# ======================================================================

def fig_architecture() -> str:
    W, H = 1060, 680
    b = [text(W / 2, 32, "Figure 5.1  K8s-FACT system architecture",
              size=16, weight="bold", anchor="middle")]
    b.append(text(W / 2, 54, "Detection, acquisition, integrity and verification planes within the cluster",
                  size=12, fill=MUTE, anchor="middle"))

    # Cluster boundary
    b.append(box(40, 80, W - 80, 470, fill=PANEL, stroke=LINE, rx=12, dash="6 4"))
    b.append(text(60, 104, "Kubernetes cluster (AKS or Minikube)", size=12, fill=MUTE, weight="bold"))

    # Workload / node
    b.append(box(70, 130, 300, 180, fill=PAPER, stroke=LINE))
    b.append(text(85, 154, "Worker node", size=13, weight="bold"))
    b.append(box(90, 170, 120, 60, fill="#fff", stroke=MUTE, rx=4))
    b.append(multiline(150, 196, ["Target pod", "(workload)"], size=11, anchor="middle", lh=15))
    b.append(box(230, 170, 120, 60, fill="#fff", stroke=MUTE, rx=4))
    b.append(multiline(290, 196, ["Falco", "(kernel probe)"], size=11, anchor="middle", lh=15))
    b.append(box(90, 245, 260, 48, fill="#fff", stroke=MUTE, rx=4))
    b.append(multiline(220, 266, ["kubelet  —  container runtime (containerd)", "checkpoint endpoint (optional)"],
                       size=10, fill=MUTE, anchor="middle", lh=13))

    # Falcosidekick
    b.append(box(430, 150, 150, 60, fill="#fff", stroke=MUTE, rx=4))
    b.append(multiline(505, 176, ["Falcosidekick", "webhook router"], size=11, anchor="middle", lh=15))

    # K8s-FACT collector (accent)
    b.append(box(430, 250, 230, 230, fill=ACCENT_SOFT, stroke=ACCENT, sw=2))
    b.append(text(545, 274, "K8s-FACT collector", size=13, weight="bold", fill=ACCENT, anchor="middle"))
    comps = [
        ("Trigger evaluator", "policy, cooldown, dedup"),
        ("Termination interposer", "finalizer hold + watchdog"),
        ("Acquisition orchestrator", "layered, volatility-ordered"),
        ("Integrity + custody", "SHA-256, Merkle, ledger"),
    ]
    cy = 288
    for head, sub in comps:
        b.append(box(445, cy, 200, 42, fill=PAPER, stroke=ACCENT, rx=4, sw=1))
        b.append(text(545, cy + 18, head, size=11, weight="bold", anchor="middle", fill=ACCENT))
        b.append(text(545, cy + 33, sub, size=9.5, fill=MUTE, anchor="middle"))
        cy += 48

    # API server
    b.append(box(710, 150, 150, 70, fill="#fff", stroke=MUTE, rx=4))
    b.append(multiline(785, 176, ["Kubernetes", "API server", "+ audit log"], size=11, anchor="middle", lh=15))

    # Evidence store
    b.append(box(710, 250, 150, 90, fill=GOOD_SOFT, stroke=GOOD, rx=4))
    b.append(multiline(785, 282, ["Evidence store", "(PV / Azure Blob", "WORM)"], size=11, anchor="middle", lh=15, fill=GOOD))
    b.append(text(785, 332, "hash-chained packages", size=9, fill=GOOD, anchor="middle", italic=True))

    # ELK / audit
    b.append(box(710, 370, 150, 70, fill="#fff", stroke=MUTE, rx=4))
    b.append(multiline(785, 396, ["ELK stack /", "Log Analytics", "(audit window)"], size=10.5, anchor="middle", lh=14))

    # Verifier outside cluster
    b.append(box(880, 250, 150, 110, fill=PAPER, stroke=INK, sw=2))
    b.append(multiline(955, 278, ["Independent", "verifier", "(k8sfact verify)"], size=11, anchor="middle", lh=15, weight="bold"))
    b.append(text(955, 338, "no cluster access", size=9, fill=MUTE, anchor="middle", italic=True))
    b.append(text(955, 234, "investigator workstation", size=10, fill=MUTE, anchor="middle"))

    # Arrows
    b.append(arrow(350, 200, 430, 180, label="detect"))
    b.append(arrow(580, 180, 430 + 115, 250, stroke=ACCENT, label="HTTP webhook"))
    # Falcosidekick -> collector
    b.append(f"<line x1='505' y1='210' x2='520' y2='250' stroke='{ACCENT}' stroke-width='1.8' marker-end='url(#arrowAccent)'/>")
    b.append(arrow(660, 300, 710, 190, stroke=ACCENT, label="read + hold", label_dy=-4))
    b.append(arrow(660, 360, 710, 300, stroke=ACCENT, label="write sealed"))
    b.append(arrow(660, 410, 710, 405, stroke=ACCENT, label="audit query", label_dy=-4))
    # store -> verifier
    b.append(f"<line x1='860' y1='300' x2='880' y2='300' stroke='{INK}' stroke-width='1.8' marker-end='url(#arrow)'/>")
    b.append(text(870, 292, "export", size=9, fill=MUTE, anchor="middle"))

    # Finalizer callout
    b.append(box(70, 340, 300, 90, fill=WARN_SOFT, stroke=WARN, rx=6))
    b.append(text(85, 362, "The key interposition", size=12, weight="bold", fill=WARN))
    b.append(multiline(85, 382, [
        "On detection the interposer adds a finalizer to",
        "the target pod. The API server then blocks the",
        "pod's removal until acquisition completes and the",
        "finalizer is released — defeating the race at t2–t3.",
    ], size=10, fill=INK, lh=13))
    b.append(arrow(370, 385, 445, 320, stroke=WARN, dash="4 3"))

    # Legend
    ly = 580
    b.append(text(60, ly, "Legend", size=12, weight="bold"))
    legend = [(ACCENT, "K8s-FACT components and actions"), (GOOD, "preserved evidence"),
              (WARN, "the race condition being defeated"), (MUTE, "existing cluster infrastructure")]
    lx = 60
    for col, lab in legend:
        b.append(box(lx, ly + 12, 16, 16, fill=col, stroke=col, rx=3))
        b.append(text(lx + 22, ly + 25, lab, size=11))
        lx += 20 + 7.0 * len(lab) + 20

    return svg(W, H, "".join(b), "K8s-FACT system architecture")


# ======================================================================
# Figure 3 — Acquisition sequence
# ======================================================================

def fig_sequence() -> str:
    W, H = 1040, 760
    b = [text(W / 2, 30, "Figure 5.2  Acquisition sequence with termination interposition",
              size=16, weight="bold", anchor="middle")]

    actors = [
        ("Falco /\nFalcosidekick", 130, MUTE),
        ("Trigger\nevaluator", 320, ACCENT),
        ("Termination\ninterposer", 500, ACCENT),
        ("Acquisition\norchestrator", 690, ACCENT),
        ("API server\n/ kubelet", 880, MUTE),
    ]
    top = 70
    bottom = 700
    lifelines = {}
    for name, x, col in actors:
        b.append(box(x - 70, top, 140, 44, fill=ACCENT_SOFT if col == ACCENT else PANEL,
                     stroke=col, rx=6))
        b.append(multiline(x, top + 19, name.split("\n"), size=11, weight="bold", anchor="middle", lh=14,
                           fill=col if col == ACCENT else INK))
        b.append(f"<line x1='{x}' y1='{top+44}' x2='{x}' y2='{bottom}' stroke='{LINE}' stroke-width='1' stroke-dasharray='4 4'/>")
        lifelines[name] = x

    def msg(y, a, bname, label, *, col=INK, dash="", back=False):
        x1, x2 = lifelines[a], lifelines[bname]
        mk = "url(#arrowAccent)" if col == ACCENT else "url(#arrow)"
        d = f" stroke-dasharray='{dash}'" if dash else ""
        s = (f"<line x1='{x1}' y1='{y}' x2='{x2}' y2='{y}' stroke='{col}' stroke-width='1.8' "
             f"marker-end='{mk}'{d}/>")
        mid = (x1 + x2) / 2
        s += text(mid, y - 6, label, size=10.5, fill=INK if col == INK else col, anchor="middle")
        return s

    def note(y, x, lines, col=WARN):
        w = 250
        s = box(x - w / 2, y, w, 16 + 14 * len(lines), fill=WARN_SOFT if col == WARN else GOOD_SOFT,
                stroke=col, rx=4, sw=1)
        s += multiline(x, y + 16, lines, size=9.5, fill=INK, anchor="middle", lh=14)
        return s

    fa, te, ti, ao, api = [n for n, _, _ in actors]
    y = top + 70
    b.append(msg(y, fa, te, "1. alert (JSON webhook)", col=MUTE)); y += 42
    b.append(msg(y, te, te, "2. evaluate policy", col=ACCENT)); y += 10
    b.append(note(y, 320, ["decision + reason recorded,", "including suppressions"], col=GOOD)); y += 54
    b.append(msg(y, te, ti, "3. authorised: acquire", col=ACCENT)); y += 40
    b.append(msg(y, ti, api, "4. PATCH pods/finalizers  (apply HOLD)", col=WARN)); y += 26
    b.append(note(y, 690, ["API server now BLOCKS pod removal:", "a DELETE sets deletionTimestamp but", "the object persists until release"], col=WARN)); y += 70
    b.append(msg(y, ti, ao, "5. begin acquisition (budget = grace period)", col=ACCENT)); y += 40
    b.append(msg(y, ao, api, "6. volatile: runtime status, checkpoint, logs", col=ACCENT)); y += 30
    b.append(msg(y, ao, api, "7. control-plane: descriptor, RBAC, events", col=ACCENT)); y += 30
    b.append(msg(y, ao, api, "8. persistent: Velero snapshot, audit window", col=ACCENT)); y += 24
    b.append(note(y, 690, ["each artefact SHA-256 hashed at source;", "every collector outcome -> custody ledger"], col=GOOD)); y += 56
    b.append(msg(y, ao, ti, "9. acquisition complete", col=ACCENT)); y += 40
    b.append(msg(y, ti, api, "10. PATCH pods/finalizers  (RELEASE hold)", col=WARN)); y += 24
    b.append(note(y, 690, ["pod deletion now proceeds normally;", "watchdog reaps any abandoned hold"], col=GOOD)); y += 54
    b.append(msg(y, ao, ao, "11. seal: Merkle root + chain link + manifest", col=ACCENT))

    return svg(W, H, "".join(b), "Acquisition sequence")


# ======================================================================
# Figure 4 — Layered evidence model
# ======================================================================

def fig_layers() -> str:
    W, H = 920, 620
    b = [text(W / 2, 32, "Figure 5.3  Layered evidence model and acquisition order",
              size=16, weight="bold", anchor="middle")]
    b.append(text(W / 2, 54, "Acquired most-volatile first, per ISO/IEC 27037:2012 Clause 6.8",
                  size=12, fill=MUTE, anchor="middle"))

    layers = [
        ("1  Pod runtime", "process state, memory (checkpoint), sockets, writable layer", WARN, "seconds", True),
        ("2  Container logs", "stdout/stderr, current + previous instance", "#b86a34", "seconds–minutes", True),
        ("3  Pod descriptor", "spec, status, owner chain, host node", "#c39b2e", "until pod removed", True),
        ("4  Cluster context", "events, service account, RBAC, network policy, config refs", ACCENT, "varies", False),
        ("5  Volume snapshot", "point-in-time PVC snapshot via Velero", "#2f6f8f", "retained", False),
        ("6  Control-plane audit", "API audit window around the detection", GOOD, "log retention", False),
        ("7  Cloud activity", "provider control-plane operations (credential pulls, scaling)", "#2d6a4f", "log retention", False),
    ]
    x, w = 90, W - 180
    y = 90
    for i, (head, sub, col, life, volatile) in enumerate(layers):
        h = 58
        soft = WARN_SOFT if volatile else ACCENT_SOFT
        b.append(box(x, y, w, h, fill=soft, stroke=col, rx=6, sw=1.6))
        b.append(text(x + 16, y + 24, head, size=13, weight="bold", fill=col))
        b.append(text(x + 16, y + 44, sub, size=11, fill=INK))
        b.append(text(x + w - 14, y + 24, life, size=10.5, fill=MUTE, anchor="end"))
        b.append(text(x + w - 14, y + 42, "volatile" if volatile else "persistent", size=9.5,
                      fill=col, anchor="end", italic=True))
        if i < len(layers) - 1:
            b.append(f"<line x1='{x+w/2}' y1='{y+h}' x2='{x+w/2}' y2='{y+h+12}' stroke='{LINE}' stroke-width='1.6' marker-end='url(#arrow)'/>")
        y += h + 12

    # volatility bracket
    b.append(f"<line x1='72' y1='92' x2='72' y2='{90+3*70-12}' stroke='{WARN}' stroke-width='3'/>")
    b.append(text(60, (92 + 90 + 3 * 70 - 12) / 2, "lost on", size=10, fill=WARN, anchor="middle"))
    b.append(text(60, (92 + 90 + 3 * 70 - 12) / 2 + 13, "termination", size=10, fill=WARN, anchor="middle"))

    return svg(W, H, "".join(b), "Layered evidence model")


# ======================================================================
# Figure 5 — Integrity structure (Merkle + chain + ledger)
# ======================================================================

def fig_integrity() -> str:
    W, H = 1020, 560
    b = [text(W / 2, 32, "Figure 5.4  Tamper-evident evidence structure",
              size=16, weight="bold", anchor="middle")]
    b.append(text(W / 2, 54, "Per-package Merkle commitment, cross-package hash chain, and the custody ledger",
                  size=12, fill=MUTE, anchor="middle"))

    # Merkle tree for one package
    b.append(text(170, 92, "Within one package: Merkle tree", size=12, weight="bold", anchor="middle"))
    root = (170, 120)
    n1, n2 = (110, 180), (230, 180)
    leaves = [(70, 250), (150, 250), (210, 250), (290, 250)]
    b.append(box(root[0] - 45, root[1] - 16, 90, 30, fill=ACCENT_SOFT, stroke=ACCENT, rx=4))
    b.append(text(root[0], root[1] + 4, "Merkle root", size=10, anchor="middle", fill=ACCENT, weight="bold"))
    for n in (n1, n2):
        b.append(box(n[0] - 32, n[1] - 14, 64, 26, fill=PAPER, stroke=MUTE, rx=4))
        b.append(text(n[0], n[1] + 3, "H(·‖·)", size=9.5, anchor="middle", fill=MUTE))
    labels = ["pod.json", "logs", "rbac", "audit"]
    for (lx, ly), lab in zip(leaves, labels):
        b.append(box(lx - 30, ly - 12, 60, 26, fill=PANEL, stroke=LINE, rx=4))
        b.append(text(lx, ly + 4, lab, size=9, anchor="middle"))
        b.append(text(lx, ly + 28, "SHA-256", size=8, anchor="middle", fill=MUTE, italic=True))
    b.append(arrow(n1[0], n1[1] - 14, root[0] - 12, root[1] + 10, stroke=MUTE, sw=1.4))
    b.append(arrow(n2[0], n2[1] - 14, root[0] + 12, root[1] + 10, stroke=MUTE, sw=1.4))
    b.append(arrow(leaves[0][0], leaves[0][1] - 12, n1[0] - 10, n1[1] + 12, stroke=MUTE, sw=1.2))
    b.append(arrow(leaves[1][0], leaves[1][1] - 12, n1[0] + 10, n1[1] + 12, stroke=MUTE, sw=1.2))
    b.append(arrow(leaves[2][0], leaves[2][1] - 12, n2[0] - 10, n2[1] + 12, stroke=MUTE, sw=1.2))
    b.append(arrow(leaves[3][0], leaves[3][1] - 12, n2[0] + 10, n2[1] + 12, stroke=MUTE, sw=1.2))
    b.append(text(170, 300, "any altered artefact changes the root", size=10, fill=WARN, anchor="middle", italic=True))

    # Chain of packages
    b.append(text(680, 92, "Across packages: hash chain", size=12, weight="bold", anchor="middle"))
    cx = 430
    for i in range(3):
        col = ACCENT
        b.append(box(cx, 115, 150, 92, fill=ACCENT_SOFT, stroke=col, rx=6))
        b.append(text(cx + 75, 134, f"Acquisition {i}", size=11, weight="bold", anchor="middle", fill=col))
        b.append(multiline(cx + 10, 152, [
            f"chain_index = {i}",
            "merkle_root = …",
            "prev_digest = …" if i else "prev_digest = ∅",
            "manifest_digest",
        ], size=9, lh=13))
        if i < 2:
            b.append(arrow(cx + 150, 161, cx + 190, 161, stroke=ACCENT,
                           label="prev←", label_dy=-6))
        cx += 190
    b.append(text(680, 228, "removing or altering any package breaks the chain", size=10, fill=WARN, anchor="middle", italic=True))

    # Ledger
    b.append(box(430, 300, 530, 210, fill=PANEL, stroke=LINE, rx=8))
    b.append(text(450, 324, "Chain-of-custody ledger  (append-only, hash-chained, ISO/IEC 27037 activities)", size=11, weight="bold"))
    entries = [
        ("identification", "trigger_accepted", "success"),
        ("preservation", "termination_hold_applied", "success"),
        ("acquisition", "collector:PodRuntime", "partial"),
        ("acquisition", "collector:VolumeSnapshot", "refused"),
        ("preservation", "termination_hold_released", "success"),
        ("preservation", "package_sealed", "success"),
    ]
    ey = 342
    for act, action, outcome in entries:
        ocol = {"success": GOOD, "partial": "#b86a34", "refused": MUTE, "failure": WARN}[outcome]
        b.append(box(450, ey, 490, 24, fill=PAPER, stroke=LINE, rx=3, sw=1))
        b.append(text(460, ey + 16, act, size=10, fill=ACCENT, weight="bold"))
        b.append(text(600, ey + 16, action, size=10))
        b.append(text(930, ey + 16, outcome, size=10, fill=ocol, anchor="end", weight="bold"))
        b.append(f"<line x1='450' y1='{ey+24}' x2='455' y2='{ey+28}' stroke='{LINE}' stroke-width='1'/>")
        ey += 28
    b.append(text(450, ey + 16, "each entry embeds the digest of its predecessor — insert, edit or delete is detected",
                  size=9.5, fill=MUTE, italic=True))

    return svg(W, H, "".join(b), "Tamper-evident evidence structure")


# ======================================================================
# Figure 6 — Experimental design
# ======================================================================

def fig_experiment() -> str:
    W, H = 1000, 560
    b = [text(W / 2, 32, "Figure 5.5  Experimental design: controlled comparison",
              size=16, weight="bold", anchor="middle")]
    b.append(text(W / 2, 54, "Six scenarios × two conditions × 30 replications; blind recovery scoring",
                  size=12, fill=MUTE, anchor="middle"))

    # Scenarios column
    b.append(box(50, 90, 230, 360, fill=PANEL, stroke=LINE, rx=8))
    b.append(text(165, 114, "Attack scenarios", size=12, weight="bold", anchor="middle"))
    scen = [
        ("AS-01", "Interactive shell"),
        ("AS-02", "SA token + API pivot"),
        ("AS-03", "Fileless (in-memory)"),
        ("AS-04", "Privileged pod create"),
        ("AS-05", "Cryptomining signature"),
        ("AS-06", "Anti-forensic + forced delete"),
    ]
    sy = 130
    for sid, name in scen:
        b.append(box(66, sy, 198, 44, fill=PAPER, stroke=LINE, rx=4))
        b.append(text(78, sy + 19, sid, size=11, weight="bold", fill=ACCENT))
        b.append(text(78, sy + 36, name, size=10))
        sy += 52

    # Two conditions
    b.append(box(360, 120, 250, 120, fill=WARN_SOFT, stroke=WARN, rx=8))
    b.append(text(485, 144, "CONTROL", size=13, weight="bold", fill=WARN, anchor="middle"))
    b.append(multiline(485, 166, ["termination.mode = observe", "(no interposition)", "reproduces baseline tools"],
                       size=10.5, anchor="middle", lh=16))

    b.append(box(360, 300, 250, 120, fill=ACCENT_SOFT, stroke=ACCENT, rx=8))
    b.append(text(485, 324, "TREATMENT", size=13, weight="bold", fill=ACCENT, anchor="middle"))
    b.append(multiline(485, 346, ["termination.mode = finalizer", "(K8s-FACT interposition)", "the contribution under test"],
                       size=10.5, anchor="middle", lh=16))

    b.append(arrow(280, 250, 360, 180, stroke=MUTE))
    b.append(arrow(280, 300, 360, 360, stroke=MUTE))

    # Scoring
    b.append(box(690, 180, 260, 180, fill=GOOD_SOFT, stroke=GOOD, rx=8))
    b.append(text(820, 206, "Blind recovery scorer", size=12, weight="bold", fill=GOOD, anchor="middle"))
    b.append(multiline(710, 230, [
        "reads sealed packages only;",
        "cannot see the condition label.",
        "",
        "Dependent variable:",
        "  volatile-evidence recovery rate",
        "  = recovered / at-risk",
        "",
        "Reported with median + IQR",
        "over 30 replications per cell.",
    ], size=10, lh=15))
    b.append(arrow(610, 180, 690, 230, stroke=GOOD))
    b.append(arrow(610, 360, 690, 320, stroke=GOOD))

    # Hypothesis
    b.append(box(50, 470, 900, 60, fill=PAPER, stroke=INK, rx=6))
    b.append(text(70, 492, "H0:  interposition does not change the proportion of at-risk (volatile) evidence recovered.",
                  size=11, weight="bold"))
    b.append(text(70, 512, "Largest expected effect at AS-06 (forced deletion); smallest at AS-05 (long-running). Reporting all six guards against selecting on the outcome.",
                  size=10, fill=MUTE))

    return svg(W, H, "".join(b), "Experimental design")


# ======================================================================

def main() -> None:
    out = Path(__file__).resolve().parent
    figures = {
        "fig1_problem.svg": fig_problem(),
        "fig2_architecture.svg": fig_architecture(),
        "fig3_sequence.svg": fig_sequence(),
        "fig4_layers.svg": fig_layers(),
        "fig5_integrity.svg": fig_integrity(),
        "fig6_experiment.svg": fig_experiment(),
    }
    for name, content in figures.items():
        (out / name).write_text(content, encoding="utf-8")
        print(f"wrote {name} ({len(content)} bytes)")


if __name__ == "__main__":
    main()
