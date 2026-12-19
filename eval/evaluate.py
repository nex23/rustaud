#!/usr/bin/env python3
"""Experimental evaluation harness for `rustaud` (stdlib-only Python 3).

Runs `rustaud scan` against the synthetic labeled corpus in `eval/dataset/`,
compares baseline (unattenuated `base_severity`) vs. contextual (AST-attenuated
effective `severity`) alerting for `severity >= high`, exports `eval/results.json`,
and prints a Markdown table ready for thesis reporting.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
GROUND_TRUTH_PATH = ROOT / "eval" / "ground_truth.json"
VULN_REPO = ROOT / "eval" / "dataset" / "repo_vulnerable"
CLEAN_REPO = ROOT / "eval" / "dataset" / "repo_clean"
RULES_DIR = ROOT / "rules"
RESULTS_PATH = ROOT / "eval" / "results.json"

SEVERITY_RANK = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def find_or_build_binary() -> Path:
    """Prefers an existing release binary, then debug binary, building if needed."""
    release_bin = ROOT / "target" / "release" / "rustaud"
    debug_bin = ROOT / "target" / "debug" / "rustaud"
    if release_bin.exists():
        return release_bin
    subprocess.run(
        ["cargo", "build", "-q", "-p", "rustaud-cli"],
        cwd=ROOT,
        check=True,
    )
    return debug_bin


def run_scan(binary: Path, target: Path) -> tuple[dict[str, Any], float]:
    """Executes `rustaud scan` returning the parsed JSON report and wall time (ms)."""
    started = time.perf_counter()
    proc = subprocess.run(
        [
            str(binary),
            "scan",
            str(target),
            "--no-git",
            "--format",
            "json",
            "--rules",
            str(RULES_DIR),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    if proc.returncode not in (0, 1):
        sys.stderr.write(f"rustaud failed (rc={proc.returncode}): {proc.stderr}\n")
        sys.exit(proc.returncode or 2)
    return json.loads(proc.stdout), elapsed_ms


def compute_metrics(
    findings: list[dict[str, Any]],
    ground_truth: list[dict[str, Any]],
    severity_field: str,
    threshold: str = "high",
) -> dict[str, Any]:
    """Computes TP, FP, FN, Precision, Recall, and F1 for findings >= threshold."""
    min_rank = SEVERITY_RANK[threshold]

    gt_true_pos = {
        (entry["file_path"], entry["line"], entry["rule_id"])
        for entry in ground_truth
        if entry["is_true_positive"]
    }

    alerted_keys: set[tuple[str, int, str]] = set()
    for f in findings:
        sev = str(f.get(severity_field, "info")).lower()
        if SEVERITY_RANK.get(sev, 0) >= min_rank:
            key = (
                f["location"]["file_path"],
                f["location"]["start_line"],
                f["rule_id"],
            )
            alerted_keys.add(key)

    tp = len(alerted_keys & gt_true_pos)
    fp = len(alerted_keys - gt_true_pos)
    fn = len(gt_true_pos - alerted_keys)

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    return {
        "threshold": threshold,
        "severity_field": severity_field,
        "alerts_emitted": len(alerted_keys),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
    }


def main() -> None:
    binary = find_or_build_binary()
    gt_doc = json.loads(GROUND_TRUTH_PATH.read_text(encoding="utf-8"))
    vuln_gt = gt_doc["repo_vulnerable"]

    vuln_report, vuln_wall_ms = run_scan(binary, VULN_REPO)
    clean_report, clean_wall_ms = run_scan(binary, CLEAN_REPO)

    findings = vuln_report["findings"]
    baseline = compute_metrics(findings, vuln_gt, severity_field="base_severity", threshold="high")
    contextual = compute_metrics(findings, vuln_gt, severity_field="severity", threshold="high")

    fp_reduction_pct = (
        ((baseline["fp"] - contextual["fp"]) / baseline["fp"]) * 100.0
        if baseline["fp"] > 0
        else 0.0
    )

    results = {
        "binary": str(binary.relative_to(ROOT)),
        "repo_vulnerable": {
            "engine_duration_ms": vuln_report["metrics"]["scan_duration_ms"],
            "wall_duration_ms": round(vuln_wall_ms, 2),
            "total_findings": vuln_report["metrics"]["total_findings"],
            "correlated_findings": vuln_report["metrics"]["correlated_findings"],
            "baseline_no_ast": baseline,
            "contextual_with_ast": contextual,
            "false_positive_reduction_pct": round(fp_reduction_pct, 2),
        },
        "repo_clean": {
            "engine_duration_ms": clean_report["metrics"]["scan_duration_ms"],
            "wall_duration_ms": round(clean_wall_ms, 2),
            "total_findings": clean_report["metrics"]["total_findings"],
        },
    }

    RESULTS_PATH.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    print("\n### Resultados de Evaluación Experimental (`rustaud`)\n")
    print("| Modo de análisis | Alertas (`>= High`) | TP | FP | FN | Precision | Recall | F1-Score | Motor (ms) |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    print(
        f"| Sin atenuación AST (`base_severity`) | {baseline['alerts_emitted']} | "
        f"{baseline['tp']} | {baseline['fp']} | {baseline['fn']} | "
        f"{baseline['precision']:.4f} | {baseline['recall']:.4f} | {baseline['f1_score']:.4f} | "
        f"{vuln_report['metrics']['scan_duration_ms']} |"
    )
    print(
        f"| Con atenuación AST (`severity`) | {contextual['alerts_emitted']} | "
        f"{contextual['tp']} | {contextual['fp']} | {contextual['fn']} | "
        f"{contextual['precision']:.4f} | {contextual['recall']:.4f} | {contextual['f1_score']:.4f} | "
        f"{vuln_report['metrics']['scan_duration_ms']} |"
    )
    print(
        f"\n- **Reducción de falsos positivos (fatiga de alertas):** `{fp_reduction_pct:.1f}%`"
    )
    print(
        f"- **Hallazgos correlacionados entre planos:** `{vuln_report['metrics']['correlated_findings']}`"
    )
    print(
        f"- **Control negativo (`repo_clean`):** `{clean_report['metrics']['total_findings']}` hallazgos "
        f"({clean_report['metrics']['scan_duration_ms']} ms)"
    )
    print(f"- **Exportado a:** `eval/results.json`\n")


if __name__ == "__main__":
    main()
