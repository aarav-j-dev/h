# K8s-FACT — Kubernetes Forensic Acquisition and Chain-of-custody Tool

A forensically sound evidence-acquisition framework for containerised cloud
environments, and the software artefact of the MSc dissertation *A Digital
Forensics Framework for Investigating Security Incidents in Containerised Cloud
Environments* (MSc Computer Forensics and Cyber Security, University of
Greenwich).

Kubernetes pods are ephemeral: when a pod terminates, its process memory,
writable filesystem layer and runtime state are destroyed, and evidence that
existed only there is lost. K8s-FACT treats a runtime detection as the trigger
for a bounded, forensically sound acquisition that completes **before** the pod
is destroyed, by interposing on the termination path with a Kubernetes
finalizer. Every artefact is hashed at the point of collection and bound into a
tamper-evident package with a hash-chained, ISO/IEC 27037-aligned chain of
custody.

> **For the full story** — design rationale, literature, evaluation — read the
> dissertation in `docs/report/`. **To build, deploy and reproduce**, follow the
> guide in `docs/guide/`. This README is the five-minute orientation.

## What it does

- **Triggers on detection.** Receives Falco alerts via a Falcosidekick webhook and
  applies a configurable policy (priority threshold, per-pod cooldown, dedup,
  rate limit) — recording the decision, including every suppression.
- **Holds the pod open.** Adds an evidence-preservation finalizer so the API
  server blocks the pod's removal until acquisition completes; a bounded hold, a
  watchdog, an opt-out label and guaranteed release keep it safe to deploy.
- **Acquires seven evidence layers** in volatility order: pod runtime (incl.
  kubelet checkpoint where available), container logs (current + previous),
  pod descriptor + owner chain, cluster context (events, RBAC, network policy),
  Velero volume snapshot, control-plane audit window, and cloud activity.
- **Seals tamper-evidently.** SHA-256 at source, a per-package Merkle root, a
  cross-package hash chain, and an append-only custody ledger.
- **Verifies independently.** A verifier that needs no cluster access re-checks
  every artefact, the Merkle root, the chain and the ledger.

## Quick start (no cluster needed)

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e .
pip install pytest pyyaml

python -m pytest -q                        # the full test suite (100+ tests)
python experiments/demo_offline.py         # whole pipeline against an in-memory cluster
python -m k8sfact.cli evaluate experiments/evaluate/tool_assessments.yaml --findings
```

`demo_offline.py` performs several acquisitions, verifies the chain and custody
ledger, and demonstrates that a single flipped bit is detected — all without a
real Kubernetes cluster, using the in-memory test double in `tests/`.

## On a real cluster

```bash
kubectl apply -f deploy/manifests/00-namespace-rbac.yaml
kubectl -n k8s-fact create secret generic k8s-fact-webhook --from-literal=token="$(openssl rand -hex 32)"
kubectl apply -f deploy/manifests/10-config.yaml
helm install falco falcosecurity/falco -n falco --create-namespace -f deploy/falco/falcosidekick-values.yaml
```

Full AKS and Minikube instructions are in `docs/guide/`.

## CLI

```
k8sfact serve        # run the webhook receiver + acquisition engine
k8sfact acquire --namespace NS --pod POD    # acquire a named pod on demand
k8sfact verify PATH  # verify a package or a whole evidence root
k8sfact evaluate experiments/evaluate/tool_assessments.yaml   # the FSR comparison matrix
k8sfact summarise PATH    # aggregate FSR self-assertions across runs
k8sfact sweep        # release orphaned evidence-preservation finalizers
k8sfact config       # print the effective configuration + fingerprint
```

## Repository layout

```
src/k8sfact/        the framework (see docs/guide §2 for a file-by-file inventory)
tests/              100+ tests incl. the in-memory cluster double and adversarial integrity tests
deploy/             Kubernetes manifests, RBAC, Falco/Falcosidekick values, audit policy
experiments/        attack scenarios, the blind recovery scorer, the FSR assessment data, offline demo
docs/diagrams/      the six figures (SVG + PNG) and their generator
docs/report/        the dissertation report (.docx) and its build script
docs/guide/         the implementation & reproduction guide (.docx) and its build script
Dockerfile          distroless, non-root image
```

## Safety, ethics and scope

All attack scenarios are **low-impact emulations** — no live malware, no external
targets, synthetic data only, in a cluster you own. The tool never acquires
secret *values* (only their names and the fact of exposure), so an evidence
package does not become a credential store. The work covers evidence
**acquisition and preservation**, not analysis. See the dissertation Chapter 3
for the full legal, social and ethical position.

## Status

Framework, tests, deployment, integrity and evaluation instruments are complete.
The quantitative experimental results (evidence-recovery rates, latencies) are
produced by running the harness on a cluster — see `docs/guide/` §7 and the
highlighted slots in the report.

## Licence

⟦ Choose a licence — MIT or Apache-2.0 are common for academic tools. ⟧

## Acknowledgements

Builds on open-source projects including Falco, Falcosidekick, Velero and the
Kubernetes Python client, and on the research cited in the dissertation's
references.
