import json
import logging
import xml.etree.ElementTree as ET
import pytest
from vaccine.core.fingerprint import NormalizationEngine, FingerPrint

# ==============================================================================
# FIXTURES
# ==============================================================================

@pytest.fixture
def mock_response(monkeypatch):
    """
    Fixture factory providing a mocked HttpResponse object.
    Dynamically mirrors changes in vaccine.config.SELECTED_HEADERS.
    """
    class MockHttpResponse:
        def __init__(self, response_content: str, content_type: str, status_code: int = 200, headers: dict = None, elapsed_time: float = 0.15):
            self.status_code = status_code
            self.response_content = response_content
            self.body_length = len(response_content) if isinstance(response_content, str) else len(response_content or b"")
            self.elapsed_time = elapsed_time
            
            # Default headers matching the test constraints
            self.headers = headers or {
                "Content-Type": content_type,
                "X-Custom-Header": "Test-Value"
            }

    def _create_mock(body, content_type, status=200, headers=None, elapsed=0.15):
        # Synchronize SELECTED_HEADERS dynamically based on provided or fallback headers
        target_headers = headers or {"Content-Type": content_type, "X-Custom-Header": "Test-Value"}
        monkeypatch.setattr("vaccine.config.SELECTED_HEADERS", list(target_headers.keys()))
        return MockHttpResponse(body, content_type, status, target_headers, elapsed)

    return _create_mock

# ==============================================================================
# TESTS FOR NORMALIZATION ENGINE
# ==============================================================================

def test_json_normalization_success():
    """Verify that matching identifiers in JSON strings are normalized correctly."""
    raw_json = json.dumps({
        "id": "12345678-abcd-ef01-2345-6789abcdef01",
        "nested": {"session-token": "ABCDEF1234567890ABCDEF1234567890"},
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


def test_html_payload_reversion_success():
    """Verify HTML processing reverts injected payloads back to original values."""
    raw_html = "<div>Found Alert: EXPLOIT_PAYLOAD</div>"
    engine = NormalizationEngine(
        body=raw_html,
        content_type_header="text/html",
        original_value="SAFE_VALUE",
        injected_payload="EXPLOIT_PAYLOAD"
    )
    result_str = engine.normalize()
    
    assert "SAFE_VALUE" in result_str
    assert "EXPLOIT_PAYLOAD" not in result_str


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
    raw_json = json.dumps({"id": "12345678-abcd-ef01-2345-6789abcdef01"})
    response = mock_response(body=raw_json, content_type="application/json; charset=utf-8")
    
    fingerprint = FingerPrint(response)
    
    assert fingerprint.status_code == 200
    assert fingerprint.body_length == len(raw_json)
    assert fingerprint.headers["content-type"] == "application/json; charset=utf-8"
    assert len(fingerprint.body_hash) == 64


def test_fingerprint_unknown_mime_does_not_crash(mock_response):
    """Verify FingerPrint fallback strategy handles non-supported content types seamlessly."""
    response = mock_response(
        body="hello world",
        content_type="text/plain",
        status=200,
        headers={"Content-Type": "text/plain"}
    )
    
    fp = FingerPrint(response)
    
    assert isinstance(fp.body_hash, str)
    assert len(fp.body_hash) == 64


def test_fingerprint_repr_output(mock_response):
    """Verify __repr__ formats metadata fields correctly for debugging logs."""
    raw_json = "{}"
    response = mock_response(body=raw_json, content_type="application/json")
    fp = FingerPrint(response)
    
    repr_str = repr(fp)
    
    assert f"{fp.status_code}" in repr_str
    assert f"{fp.body_length}" in repr_str
    assert f"{fp.body_hash}" in repr_str
