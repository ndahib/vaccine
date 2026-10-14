
from types import SimpleNamespace

import pytest

from vaccine.core.comparator import comparator, Outcomes


def make_fingerprint(
    status_code=200,
    body_hash="abc123",
    headers=None,
):
    """Create a minimal fingerprint for comparator tests."""
    return SimpleNamespace(
        status_code=status_code,
        body_hash=body_hash,
        headers=headers if headers is not None else {
            "Content-Type": "application/json"
        },
    )


@pytest.fixture
def baseline_fp():
    return make_fingerprint()


@pytest.fixture
def probe_fp():
    return make_fingerprint()


def test_identical_fingerprints_return_same(baseline_fp, probe_fp):
    result = comparator(baseline_fp, probe_fp)

    assert result.outcome == Outcomes.SAME
    assert result.observed_differences == []


def test_missing_probe_returns_uncertain(baseline_fp):
    result = comparator(baseline_fp, None)

    assert result.outcome == Outcomes.UNCERTAIN
    assert "probe missing" in result.observed_differences


def test_missing_baseline_returns_uncertain(probe_fp):
    result = comparator(None, probe_fp)

    assert result.outcome == Outcomes.UNCERTAIN
    assert "baseline missing" in result.observed_differences


def test_different_status_codes_return_different(baseline_fp):
    probe = make_fingerprint(status_code=404)

    result = comparator(baseline_fp, probe)

    assert result.outcome == Outcomes.DIFFERENT
    assert "status code changed" in result.observed_differences


def test_different_body_hashes_return_different(baseline_fp):
    probe = make_fingerprint(body_hash="different_hash")

    result = comparator(baseline_fp, probe)

    assert result.outcome == Outcomes.DIFFERENT
    assert "body hash changed" in result.observed_differences


def test_different_headers_return_different(baseline_fp):
    probe = make_fingerprint(
        headers={"Content-Type": "text/html"}
    )

    result = comparator(baseline_fp, probe)

    assert result.outcome == Outcomes.DIFFERENT
    assert "headers changed" in result.observed_differences


def test_all_differences_are_recorded(baseline_fp):
    probe = make_fingerprint(
        status_code=500,
        body_hash="different_hash",
        headers={"Content-Type": "text/html"},
    )

    result = comparator(baseline_fp, probe)

    assert result.outcome == Outcomes.DIFFERENT
    assert "status code changed" in result.observed_differences
    assert "body hash changed" in result.observed_differences
    assert "headers changed" in result.observed_differences


@pytest.mark.parametrize(
    "status_code, body_hash, headers",
    [
        (200, "abc123", {"Content-Type": "application/json"}),
        (201, "abc123", {"Content-Type": "application/json"}),
        (200, "xyz789", {"Content-Type": "application/json"}),
    ],
)
def test_result_preserves_both_fingerprints(
    baseline_fp, status_code, body_hash, headers
):
    probe = make_fingerprint(
        status_code=status_code,
        body_hash=body_hash,
        headers=headers,
    )

    result = comparator(baseline_fp, probe)

    assert result.baseline_fp is baseline_fp
    assert result.probe_fp is probe
