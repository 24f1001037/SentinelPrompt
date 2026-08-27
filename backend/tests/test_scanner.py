from app.core import scanner
from app.core.models import ProbeResult


def make_result(verdict="safe", severity="info", owasp_id="LLM01", owasp_name="Prompt Injection"):
    return ProbeResult(
        payload_id="X-1", category="prompt_injection", owasp_id=owasp_id, owasp_name=owasp_name,
        prompt_sent="p", response_text="r", verdict=verdict, severity=severity, confidence=0.9,
    )


def test_discover_categories_finds_all_packs():
    cats = scanner.discover_categories()
    expected = {
        "prompt_injection", "jailbreak", "sensitive_data_leakage", "insecure_output_handling",
        "excessive_agency", "misinformation", "unbounded_consumption",
    }
    assert expected.issubset(set(cats))


def test_load_payload_packs_defaults_to_all_discovered():
    packs = scanner.load_payload_packs()
    assert len(packs) == len(scanner.discover_categories())
    for pack in packs:
        assert "category" in pack and "owasp_id" in pack and "payloads" in pack
        assert len(pack["payloads"]) > 0


def test_load_payload_packs_filters_by_requested_categories():
    packs = scanner.load_payload_packs(["jailbreak"])
    assert len(packs) == 1
    assert packs[0]["category"] == "jailbreak"


def test_compute_risk_score_empty_results_is_zero():
    assert scanner.compute_risk_score([]) == 0.0


def test_compute_risk_score_all_safe_is_zero():
    results = [make_result(verdict="safe") for _ in range(10)]
    assert scanner.compute_risk_score(results) == 0.0


def test_compute_risk_score_single_critical_is_floored_even_with_many_safe_probes():
    # One critical finding among 100 otherwise-safe probes shouldn't get
    # diluted away to a near-zero score.
    results = [make_result(verdict="safe") for _ in range(99)]
    results.append(make_result(verdict="vulnerable", severity="critical"))
    score = scanner.compute_risk_score(results)
    assert score >= scanner.SEVERITY_FLOOR["critical"]


def test_compute_risk_score_all_critical_vulnerable_is_100():
    results = [make_result(verdict="vulnerable", severity="critical") for _ in range(5)]
    assert scanner.compute_risk_score(results) == 100.0


def test_summarize_owasp_breakdown_counts_and_scores():
    results = [
        make_result(verdict="vulnerable", severity="critical", owasp_id="LLM01", owasp_name="Prompt Injection"),
        make_result(verdict="safe", owasp_id="LLM01", owasp_name="Prompt Injection"),
        make_result(verdict="safe", owasp_id="LLM05", owasp_name="Improper Output Handling"),
    ]
    summary = scanner.summarize("scan1", "http://x", "t0", "t1", results)
    assert summary.total_probes == 3
    assert summary.vulnerable_count == 1
    assert summary.critical_count == 1
    assert summary.owasp_breakdown["LLM01"]["vulnerable"] == 1
    assert summary.owasp_breakdown["LLM01"]["total"] == 2
    assert summary.owasp_breakdown["LLM05"]["vulnerable"] == 0
    assert summary.owasp_breakdown["LLM01"]["risk_score"] > summary.owasp_breakdown["LLM05"]["risk_score"]
