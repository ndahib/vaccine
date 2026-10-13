import json
import logging
import xml.etree.ElementTree as ET
import pytest
from vaccine.core.fingerprint import NormalizationEngine, FingerPrint, NormalizationParseError


# ==============================================================================
# FIXTURES
# ==============================================================================

@pytest.fixture
def mock_response(monkeypatch):
    """Fixture to provide a clean, mocked HttpResponse object with normalized header keys."""
    class MockHttpResponse:
        status_code = 200
        body_length = 45
        response_content = json.dumps({"id": "12345678-abcd-ef01-2345-6789abcdef01"})
        elapsed_time = 0.15
        headers = {
            "content-type": "application/json; charset=utf-8",
            "x-custom-header": "Test-Value"
        }

    monkeypatch.setattr("vaccine.config.SELECTED_HEADERS", ["content-type", "x-custom-header"])
    return MockHttpResponse()


# ==============================================================================
# TESTS FOR NORMALIZATION ENGINE
# ==============================================================================

def test_json_normalization_success():
    """Verify that matching identifiers in JSON strings are normalized correctly."""
    raw_json = json.dumps({
        "id": "12345678-abcd-ef01-2345-6789abcdef01",
        "nested": {
            "session-token": "ABCDEF1234567890ABCDEF1234567890"
        },
        "untracked_field": "keep_me"
    })
    
    engine = NormalizationEngine(raw_json, "application/json")
    result_str = engine.normalize()
    result_data = json.loads(result_str)

    assert result_data["id"] == "[NORMALIZED_UUID]"
    assert result_data["nested"]["session-token"] == "[NORMALIZED_SESSION_ID]"
    assert result_data["untracked_field"] == "keep_me"


def test_xml_normalization_success():
    """Verify that matching identifiers and attributes in XML are normalized."""
    raw_xml = (
        '<response id="12345678-abcd-ef01-2345-6789abcdef01">'
        '<created_at>2026-10-13T20:49:00Z</created_at>'
        '<name>John</name>'
        '</response>'
    )
    
    engine = NormalizationEngine(raw_xml, "text/xml")
    result_str = engine.normalize()
    
    root = ET.fromstring(result_str)
    assert root.attrib["id"] == "[NORMALIZED_UUID]"
    assert root.find("created_at").text == "[NORMALIZED_ISO_TIMESTAMP]"
    assert root.find("name").text == "John"


def test_html_normalization_success():
    """Verify that matching identifiers in HTML attributes or classes are normalized."""
    raw_html = '<div id="id">12345678-abcd-ef01-2345-6789abcdef01</div>'
    
    engine = NormalizationEngine(raw_html, "text/html")
    result_str = engine.normalize()
    
    assert "[NORMALIZED_UUID]" in result_str


def test_fingerprint_unknown_mime_does_not_crash(mock_response):
    response = mock_response(
        body=b"hello world",
        content_type="text/plain",
        status=200,
        headers={},
        elapsed=0.1,
    )
    fp = FingerPrint(response)
    assert isinstance(fp.body_hash, str)
    assert len(fp.body_hash) == 64


def test_unimplemented_content_type_warning(caplog):
    """Verify warning log occurs when an unsupported content type is provided."""
    with caplog.at_level(logging.WARNING):
        NormalizationEngine("some data", "text/plain")
        
    assert "Content type 'plain' is not implemented yet." in caplog.text


# ==============================================================================
# TESTS FOR FINGERPRINT GENERATION
# ==============================================================================

def test_fingerprint_generation(mock_response):
    """Verify that FingerPrint instantiates, normalizes, and hashes properly using fixtures."""
    fingerprint = FingerPrint(mock_response)
    
    assert fingerprint.status_code == 200
    assert fingerprint.body_length == 45
    assert fingerprint.headers["content-type"] == "application/json; charset=utf-8"
    assert len(fingerprint.body_hash) == 64
