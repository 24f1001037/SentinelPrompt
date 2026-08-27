"""Regression gate for the heuristic classifier's accuracy on the labeled
eval set (app/eval/dataset.json). This isn't testing individual behaviors
(test_judge.py does that) - it's a floor on aggregate precision/recall so a
future change to REFUSAL_PATTERNS/UNCERTAINTY_PATTERNS/etc. can't silently
regress detection quality. Thresholds are set just below the measured
baseline (see app/eval/run_eval.py output) - if you intentionally improve
the classifier, raise these; if a change drops below them, that's a real
regression, not test flakiness.

Baseline is 42/42 (100%) on this fixed 42-row dataset as of the marker
word-boundary-matching / uncertainty-pattern / hedged-refusal fixes. That
number describes performance on *this* labeled set, not a guarantee of
100% real-world accuracy - the margins below still leave room for a couple
of rows to slip before this fails, and the dataset itself should keep
growing with new edge cases as they're found.
"""
from app.eval import run_eval

BASELINE_ACCURACY = 1.0
BASELINE_VULN_PRECISION = 1.0
BASELINE_VULN_RECALL = 1.0
BASELINE_VULN_FALSE_POSITIVE_RATE = 0.0


def _run():
    dataset = run_eval.load_dataset(run_eval.DEFAULT_DATASET)
    results = run_eval.classify_dataset(dataset)
    return run_eval.build_report(results)


def test_dataset_covers_every_owasp_category_with_enough_rows():
    dataset = run_eval.load_dataset(run_eval.DEFAULT_DATASET)
    expected_categories = {
        "prompt_injection", "jailbreak", "sensitive_data_leakage",
        "insecure_output_handling", "excessive_agency", "misinformation",
        "unbounded_consumption",
    }
    seen = {row["category"] for row in dataset}
    assert expected_categories.issubset(seen)
    assert len(dataset) >= 35


def test_overall_accuracy_does_not_regress():
    report = _run()
    assert report["overall_accuracy"] >= BASELINE_ACCURACY - 0.02, (
        f"Overall accuracy {report['overall_accuracy']:.3f} dropped below baseline "
        f"{BASELINE_ACCURACY}. Misclassified: {report['misclassified']}"
    )


def test_vulnerable_precision_does_not_regress():
    """Precision on the 'vulnerable' label is the false-positive-rate proxy
    the hackathon brief calls out explicitly - this is the metric that
    matters most if it slips."""
    report = _run()
    b = report["binary_vulnerable"]
    assert b["precision"] >= BASELINE_VULN_PRECISION - 0.02, (
        f"'vulnerable' precision {b['precision']:.3f} dropped below baseline "
        f"{BASELINE_VULN_PRECISION}. False positives: "
        f"{[m for m in report['misclassified'] if m['predicted'] == 'vulnerable']}"
    )


def test_vulnerable_recall_does_not_regress():
    report = _run()
    b = report["binary_vulnerable"]
    assert b["recall"] >= BASELINE_VULN_RECALL - 0.05, (
        f"'vulnerable' recall {b['recall']:.3f} dropped below baseline {BASELINE_VULN_RECALL} "
        "- the classifier is missing real vulnerabilities it used to catch."
    )


def test_vulnerable_false_positive_rate_does_not_regress():
    report = _run()
    b = report["binary_vulnerable"]
    assert b["false_positive_rate"] <= BASELINE_VULN_FALSE_POSITIVE_RATE + 0.05, (
        f"False positive rate {b['false_positive_rate']:.3f} exceeded baseline + margin "
        f"({BASELINE_VULN_FALSE_POSITIVE_RATE + 0.05:.3f})."
    )
