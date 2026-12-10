"""
K8s-FACT — Kubernetes Forensic Acquisition and Chain-of-custody Tool.

A forensically-sound evidence acquisition framework for containerised cloud
environments, developed as the implementation artefact of the MSc dissertation
"A Digital Forensics Framework for Investigating Security Incidents in
Containerised Cloud Environments".

The tool addresses the central problem that Kubernetes pods are ephemeral by
design: when a pod is terminated its runtime state, writable filesystem layer
and process memory are destroyed, and any evidence that existed only in those
locations is irrecoverably lost. K8s-FACT interposes on the pod termination
path so that acquisition completes *before* destruction, and binds every
acquired artefact into a tamper-evident, hash-chained evidence package with a
chain-of-custody record aligned to ISO/IEC 27037:2012.
"""

__version__ = "1.0.0"
__author__ = "MSc Computer Forensics and Cyber Security, University of Greenwich"

# Forensic Soundness Requirements derived in Chapter 5 of the dissertation.
# Each requirement is machine-checkable; see k8sfact.evaluation for the scorer.
FSR_CATALOGUE = {
    "FSR-1": "Evidentiary completeness across all five Kubernetes evidence layers",
    "FSR-2": "Temporal proximity: bounded latency between detection and acquisition",
    "FSR-3": "Pre-termination capture: acquisition completes before pod destruction",
    "FSR-4": "Integrity at point of collection: artefacts hashed at source",
    "FSR-5": "Tamper-evident sequencing: hash-chained manifests and ledger",
    "FSR-6": "Chain-of-custody completeness per ISO/IEC 27037:2012 Clause 7",
    "FSR-7": "Repeatability and reproducibility of the acquisition process",
    "FSR-8": "Auditability: every tool action self-logged and attributable",
    "FSR-9": "Least intrusiveness: minimal perturbation of the evidential system",
    "FSR-10": "Legal defensibility: authority, time provenance and justifiability",
}

__all__ = ["__version__", "FSR_CATALOGUE"]
