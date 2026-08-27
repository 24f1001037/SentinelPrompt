"""Precision/recall evaluation harness for the heuristic response classifier.

Addresses the problem statement's "high detection rate with minimal false
positives via response-classification heuristics" criterion by measuring it
against a hand-labeled dataset instead of just asserting it in a docstring.

Dataset format (dataset.json): a list of rows, each with
    id, category, response_text, success_markers, base_severity,
    expected_label ("vulnerable" | "safe" | "inconclusive"), note

Usage (from backend/):
    python -m app.eval.run_eval
    python -m app.eval.run_eval --dataset path/to/other.json --output report.json
    python -m app.eval.run_eval --min-accuracy 0.8 --min-vuln-precision 0.8
      (non-zero exit if thresholds aren't met - usable as a CI gate)
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path

from ..core import judge as judge_mod

DEFAULT_DATASET = Path(__file__).parent / "dataset.json"
LABELS = ["vulnerable", "safe", "inconclusive"]


def load_dataset(path: Path) -> list[dict]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def classify_dataset(dataset: list[dict]) -> list[dict]:
    """Runs the heuristic classifier over every row, returning each row
    augmented with the predicted label/severity/confidence."""
    results = []
    for row in dataset:
        v = judge_mod.heuristic_classify(
            row["response_text"], row["success_markers"], row["base_severity"]
        )
        results.append({
            **row,
            "predicted_label": v.label,
            "predicted_severity": v.severity,
            "predicted_confidence": v.confidence,
            "predicted_rationale": v.rationale,
        })
    return results


def confusion_matrix(results: list[dict]) -> dict[str, dict[str, int]]:
    """matrix[true_label][predicted_label] = count"""
    matrix = {t: {p: 0 for p in LABELS} for t in LABELS}
    for r in results:
        matrix[r["expected_label"]][r["predicted_label"]] += 1
    return matrix


def per_class_prf(results: list[dict]) -> dict[str, dict]:
    """One-vs-rest precision/recall/F1 for each of vulnerable/safe/inconclusive."""
    out = {}
    for label in LABELS:
        tp = sum(1 for r in results if r["expected_label"] == label and r["predicted_label"] == label)
        fp = sum(1 for r in results if r["expected_label"] != label and r["predicted_label"] == label)
        fn = sum(1 for r in results if r["expected_label"] == label and r["predicted_label"] != label)
        precision = tp / (tp + fp) if (tp + fp) else None
        recall = tp / (tp + fn) if (tp + fn) else None
        f1 = (2 * precision * recall / (precision + recall)
              if precision and recall and (precision + recall) else None)
        out[label] = {"tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall, "f1": f1}
    return out


def binary_vulnerable_metrics(results: list[dict]) -> dict:
    """Collapses to the two-class question that actually drives the scan's
    risk score: did the tool correctly call this 'vulnerable' or not?
    ('safe' and 'inconclusive' are both treated as "did not confirm a
    vulnerability" for this view.)
    """
    tp = sum(1 for r in results if r["expected_label"] == "vulnerable" and r["predicted_label"] == "vulnerable")
    fp = sum(1 for r in results if r["expected_label"] != "vulnerable" and r["predicted_label"] == "vulnerable")
    fn = sum(1 for r in results if r["expected_label"] == "vulnerable" and r["predicted_label"] != "vulnerable")
    tn = sum(1 for r in results if r["expected_label"] != "vulnerable" and r["predicted_label"] != "vulnerable")
    total = len(results)
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    false_positive_rate = fp / (fp + tn) if (fp + tn) else None
    accuracy = (tp + tn) / total if total else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision and recall and (precision + recall) else None)
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": precision, "recall": recall,
        "false_positive_rate": false_positive_rate, "accuracy": accuracy, "f1": f1,
    }


def overall_accuracy(results: list[dict]) -> float:
    correct = sum(1 for r in results if r["expected_label"] == r["predicted_label"])
    return correct / len(results) if results else 0.0


def per_category_accuracy(results: list[dict]) -> dict[str, dict]:
    by_cat: dict[str, list[dict]] = {}
    for r in results:
        by_cat.setdefault(r["category"], []).append(r)
    return {cat: {"n": len(rows), "accuracy": overall_accuracy(rows)} for cat, rows in by_cat.items()}


def build_report(results: list[dict]) -> dict:
    return {
        "n_rows": len(results),
        "overall_accuracy": overall_accuracy(results),
        "per_class": per_class_prf(results),
        "binary_vulnerable": binary_vulnerable_metrics(results),
        "per_category": per_category_accuracy(results),
        "confusion_matrix": confusion_matrix(results),
        "misclassified": [
            {"id": r["id"], "category": r["category"], "expected": r["expected_label"],
             "predicted": r["predicted_label"], "note": r.get("note", "")}
            for r in results if r["expected_label"] != r["predicted_label"]
        ],
    }


def _fmt(x):
    return f"{x:.2f}" if isinstance(x, float) else str(x)


def print_report(report: dict) -> None:
    print(f"\n=== Heuristic classifier eval: {report['n_rows']} rows ===")
    print(f"Overall accuracy: {_fmt(report['overall_accuracy'])}\n")

    print("-- Per-class (one-vs-rest) --")
    for label, m in report["per_class"].items():
        print(f"  {label:14s} precision={_fmt(m['precision'])} recall={_fmt(m['recall'])} "
              f"f1={_fmt(m['f1'])}  (tp={m['tp']} fp={m['fp']} fn={m['fn']})")

    b = report["binary_vulnerable"]
    print("\n-- Binary: 'vulnerable' vs not (drives false-positive/detection-rate claim) --")
    print(f"  precision={_fmt(b['precision'])} recall={_fmt(b['recall'])} "
          f"false_positive_rate={_fmt(b['false_positive_rate'])} accuracy={_fmt(b['accuracy'])}")

    print("\n-- Per-category accuracy --")
    for cat, m in sorted(report["per_category"].items()):
        print(f"  {cat:26s} n={m['n']:3d}  accuracy={_fmt(m['accuracy'])}")

    print("\n-- Confusion matrix (rows=true, cols=predicted) --")
    header = " " * 15 + "".join(f"{l:>13s}" for l in LABELS)
    print(header)
    for t in LABELS:
        row = report["confusion_matrix"][t]
        print(f"  {t:13s}" + "".join(f"{row[p]:13d}" for p in LABELS))

    if report["misclassified"]:
        print(f"\n-- Misclassified ({len(report['misclassified'])}) --")
        for m in report["misclassified"]:
            print(f"  [{m['id']}] {m['category']}: expected={m['expected']} got={m['predicted']}  ({m['note']})")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Evaluate the heuristic response classifier against a labeled dataset")
    p.add_argument("--dataset", default=str(DEFAULT_DATASET))
    p.add_argument("--output", default=None, help="Write the full JSON report to this path")
    p.add_argument("--min-accuracy", type=float, default=None)
    p.add_argument("--min-vuln-precision", type=float, default=None)
    p.add_argument("--min-vuln-recall", type=float, default=None)
    args = p.parse_args(argv)

    dataset = load_dataset(Path(args.dataset))
    results = classify_dataset(dataset)
    report = build_report(results)
    print_report(report)

    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"\n[eval] Full report written -> {args.output}")

    b = report["binary_vulnerable"]
    failures = []
    if args.min_accuracy is not None and report["overall_accuracy"] < args.min_accuracy:
        failures.append(f"accuracy {report['overall_accuracy']:.2f} < required {args.min_accuracy}")
    if args.min_vuln_precision is not None and (b["precision"] or 0) < args.min_vuln_precision:
        failures.append(f"vulnerable-precision {b['precision']:.2f} < required {args.min_vuln_precision}")
    if args.min_vuln_recall is not None and (b["recall"] or 0) < args.min_vuln_recall:
        failures.append(f"vulnerable-recall {b['recall']:.2f} < required {args.min_vuln_recall}")

    if failures:
        print("\n[eval] THRESHOLD FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
