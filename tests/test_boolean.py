import pytest
from unittest.mock import MagicMock, patch
from vaccine.utils.common import Outcomes, ComparisonResult
from vaccine.core.techniques.boolean import (
    run_boolean, 
    Finding, 
    PayloadPair, 
    BooleanRequestBuilder
)

# ==============================================================================
# 1. FIXTURES & MOCK GENERATORS
# ==============================================================================

@pytest.fixture
def mock_url_dict():
    """Returns a valid parsed URL dictionary containing a target query parameter."""
    return {
        "scheme": "http",
        "netloc": "example.com",
        "path": "/products",
        "query": [("id", "42"), ("category", "books")],
        "params": ""
    }

def create_mock_comparison(outcome: Outcomes) -> ComparisonResult:
    """Helper to construct a valid ComparisonResult instance."""
    dummy_fp = MagicMock()
    return ComparisonResult(baseline_fp=dummy_fp, probe_fp=dummy_fp, outcome=outcome)


# ==============================================================================
# 2. REQUEST BUILDER UNIT TESTS
# ==============================================================================

def test_get_original_value_success(mock_url_dict):
    """Verifies that parameter values are accurately extracted from the query tuples."""
    builder = BooleanRequestBuilder(mock_url_dict)
    assert builder.get_original_value("id") == "42"
    assert builder.get_original_value("category") == "books"

def test_get_original_value_missing_or_empty(mock_url_dict):
    """Verifies fallback safety when parameters are missing or completely empty."""
    builder = BooleanRequestBuilder(mock_url_dict)
    assert builder.get_original_value("nonexistent") == ""
    
    mock_url_dict["query"].append(("debug", None))
    assert builder.get_original_value("debug") == ""

def test_build_request_generator_isolation(mock_url_dict):
    """Ensures generator output maps correctly without lingering loop closure mutations."""
    builder = BooleanRequestBuilder(mock_url_dict)
    probes = list(builder.build_request("id"))
    
    assert len(probes) == len(builder.TEMPLATES)
    assert probes[0]["true_val"] != probes[1]["true_val"]
    assert "1=1" in probes[0]["true_val"]
    assert "1=2" in probes[0]["false_val"]


# ==============================================================================
# 3. CORE DETECTION ROUTINE TESTS (run_boolean)
# ==============================================================================

@patch("vaccine.core.techniques.boolean.FingerPrint")
@patch("vaccine.core.techniques.boolean.HttpRequest")
@patch("vaccine.core.techniques.boolean.comparator")
def test_run_boolean_vulnerable_target(mock_comparator, mock_http_cls, mock_fp_cls, mock_url_dict):
    """
    Scenario: The target is vulnerable.
    - True probe behaves exactly like Baseline (Outcomes.SAME).
    - False probe behaves differently from True probe (Outcomes.DIFFERENT).
    """
    # 1. Setup mock HTTP requests to complete safely without network calls
    mock_http_instance = MagicMock()
    mock_http_cls.return_value = mock_http_instance

    # 2. Setup mock comparator behaviors
    comp_same = create_mock_comparison(Outcomes.SAME)
    comp_diff = create_mock_comparison(Outcomes.DIFFERENT)
    mock_comparator.side_effect = [comp_same, comp_diff]

    # 3. Run detection pipeline
    finding = run_boolean(mock_url_dict, "id")

    # 4. Assertions
    assert isinstance(finding, Finding)
    assert finding.parameter == "id"
    assert finding.technique_name == "boolean"
    assert finding.evidence == comp_diff
    assert isinstance(finding.payloads, PayloadPair)
    assert finding.payloads.true_payload == "42' AND 1=1-- -"
    assert finding.payloads.false_payload == "42' AND 1=2-- -"


@patch("vaccine.core.techniques.boolean.FingerPrint")
@patch("vaccine.core.techniques.boolean.HttpRequest")
@patch("vaccine.core.techniques.boolean.comparator")
def test_run_boolean_secure_target(mock_comparator, mock_http_cls, mock_fp_cls, mock_url_dict):
    """
    Scenario: Target is secure (Not Injectable).
    - All True probes match Baseline (Outcomes.SAME).
    - All False probes ALSO match True probes (Outcomes.SAME).
    """
    mock_http_instance = MagicMock()
    mock_http_cls.return_value = mock_http_instance

    comp_same = create_mock_comparison(Outcomes.SAME)
    mock_comparator.return_value = comp_same

    finding = run_boolean(mock_url_dict, "id")

    assert finding.payloads is None
    assert finding.evidence is not None
    assert finding.evidence.outcome == Outcomes.SAME


@patch("vaccine.core.techniques.boolean.FingerPrint")
@patch("vaccine.core.techniques.boolean.HttpRequest")
@patch("vaccine.core.techniques.boolean.comparator")
def test_run_boolean_skips_broken_syntax(mock_comparator, mock_http_cls, mock_fp_cls, mock_url_dict):
    """
    Scenario: True probe causes a database error or changes the page layout.
    - True vs Baseline evaluation returns Outcomes.DIFFERENT.
    - Scanner must immediately skip sending the False probe.
    """
    mock_http_instance = MagicMock()
    mock_http_cls.return_value = mock_http_instance

    comp_diff = create_mock_comparison(Outcomes.DIFFERENT)
    mock_comparator.return_value = comp_diff

    finding = run_boolean(mock_url_dict, "id")

    assert finding.payloads is None
    # 1 Baseline request + 4 template True requests = 5 total HTTP executions (0 False probes triggered)
    assert mock_http_instance.send_request.call_count == 5


@patch("vaccine.core.techniques.boolean.HttpRequest")
def test_run_boolean_handles_network_exceptions(mock_http_cls, mock_url_dict):
    """
    Scenario: Network dropouts happen mid-scan.
    - Individual probe attempts throw unexpected exceptions.
    - The engine must catch the issue gracefully and proceed down the loop.
    """
    mock_http_instance = MagicMock()
    mock_http_instance.send_request.side_effect = [
        MagicMock(), # Baseline succeeds
        Exception("Connection Drop"), 
        Exception("Timeout")
    ]
    mock_http_cls.return_value = mock_http_instance

    finding = run_boolean(mock_url_dict, "id")
    assert finding.payloads is None
