from vaccine.core.http_client import HttpResponse
from vaccine.config import SELECTED_HEADERS
from hashlib import sha256
import json
from bs4 import BeautifulSoup
import re
import logging
from typing import Optional, Any
import xml.etree.ElementTree as ET
from vaccine.utils.exceptions import NormalizationParseError
logger = logging.getLogger(__name__)



class NormalizationEngine:
    # ==========================================
    # 1. DEFINE KNOWN PATTERNS & REGEXES
    # ==========================================
    KNOWN_PATTERNS = {
        "UUID": re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I),
        "ISO_TIMESTAMP": re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"),
        "SESSION_ID": re.compile(r"^[A-Z0-9]{32}$", re.I),
        "REQUEST_ID": re.compile(r"^[a-f0-9-]+$", re.I)
    }
    
    SAFE_RULES = {
        "id": "UUID",
        "created_at": "ISO_TIMESTAMP",
        "updated_at": "ISO_TIMESTAMP",
        "request_id": "REQUEST_ID",
        "session-token": "SESSION_ID"
    }
    
    mime_types = ["json", "xml", "html"]

    def __init__(self, body: str, content_type_header: str, payload_to_strip: str = None):
        if isinstance(body, bytes):
            body = body.decode("utf-8", errors="replace")
        self.body = body
        self.payload_to_strip = payload_to_strip
        # 👇 DO IT RIGHT HERE 👇
        if payload_to_strip:
            body = body.replace(payload_to_strip, "[STRIPPED]")
            # Also strip the URL-encoded version, just in case it's reflected that way
            import urllib.parse
            encoded_payload = urllib.parse.quote_plus(payload_to_strip)
            body = body.replace(encoded_payload, "[STRIPPED]")
        # 👆 ----------------- 👆

        parts = content_type_header.split('/')
        self.mime_type = parts[1].lower().strip() if len(parts) > 1 else ""
        
        logger.debug(f"Parsing engine active. Target MIME type identified: {self.mime_type}")
        if self.mime_type not in self.mime_types:
            logger.warning(f"Content type '{self.mime_type}' is not implemented yet.")

    def _should_normalize(self, identifier: str, value: str) -> Optional[str]:
        """Helper to check if a value matches a safe rule pattern."""
        if identifier in self.SAFE_RULES:
            pattern_name = self.SAFE_RULES[identifier]
            pattern = self.KNOWN_PATTERNS.get(pattern_name)
            if pattern and isinstance(value, str) and pattern.match(value.strip()):
                return f"[NORMALIZED_{pattern_name}]"
        return None

    # ==========================================
    # 2. XML PROCESSOR
    # ==========================================
    def _xml_processor(self) -> str:
        try:
            root = ET.fromstring(self.body)
            self._xml_traverse_and_normalize(root)
            return ET.tostring(root, encoding="utf-8", method="xml").decode("utf-8")
        except ET.ParseError as e:
            logger.error("Failed parsing the XML body payload context.", exc_info=True)
            # raise NormalizationParseError("Invalid XML structure detected") from e
            return self.body

    def _xml_traverse_and_normalize(self, element: ET.Element):
        if element.text and not list(element):
            norm_val = self._should_normalize(element.tag, element.text)
            if norm_val:
                element.text = norm_val
                
        for attr_name, attr_val in list(element.attrib.items()):
            norm_val = self._should_normalize(attr_name, attr_val)
            if norm_val:
                element.attrib[attr_name] = norm_val
                
        for child in element:
            self._xml_traverse_and_normalize(child)

    # ==========================================
    # 3. JSON PROCESSOR
    # ==========================================
    def _json_processor(self) -> str:
        try:
            data = json.loads(self.body)
            normalized_data = self._json_traverse_and_normalize(data)
            return json.dumps(normalized_data, sort_keys=True)
        except json.JSONDecodeError as e:
            logger.error("Failed parsing the JSON body payload context.", exc_info=True)
            # raise NormalizationParseError("Invalid JSON structure detected") from e
            return self.body

    def _json_traverse_and_normalize(self, data: Any) -> Any:
        if isinstance(data, dict):
            new_dict = {}
            for key, value in data.items():
                if isinstance(value, str):
                    norm_val = self._should_normalize(key, value)
                    if norm_val:
                        new_dict[key] = norm_val
                        continue
                new_dict[key] = self._json_traverse_and_normalize(value)
            return new_dict
        elif isinstance(data, list):
            return [self._json_traverse_and_normalize(item) for item in data]
        return data

    # ==========================================
    # 4. HTML PROCESSOR
    # ==========================================
    def _html_processor(self) -> str:
        try:
            soup = BeautifulSoup(self.body, "html.parser")
            for identifier in self.SAFE_RULES.keys():
                elements = (soup.find_all(attrs={"id": identifier}) + 
                            soup.find_all(attrs={"class": identifier}) + 
                            soup.find_all(attrs={"name": identifier}))
                for el in elements:
                    if el.string:
                        norm_val = self._should_normalize(identifier, el.string)
                        if norm_val:
                            el.string = norm_val
                            
            for el in soup.find_all(True):
                for attr in list(el.attrs.keys()):
                    val = el.attrs[attr]
                    val_str = " ".join(val) if isinstance(val, list) else str(val)
                    norm_val = self._should_normalize(attr, val_str)
                    if norm_val:
                        el.attrs[attr] = norm_val
            return soup.encode(formatter="minimal").decode("utf-8")
        except Exception as e:
            logger.error(f"Failed parsing HTML body context due to: {e}", exc_info=True)
            # raise NormalizationParseError("Invalid HTML structure detected") from e
            return self.body

    def normalize(self) -> str:
        """Normalizes dynamic values in known payload types to make responses fingerprintable."""
        if self.mime_type == "json":
            return self._json_processor()
        elif self.mime_type == "xml":
            return self._xml_processor()
        elif self.mime_type == "html":
            return self._html_processor()
        return self.body


class FingerPrint:
    def __repr__(self):
        return f"{self.status_code} + {self.body_length} + {self.body_hash} + {self.headers} + {self.elapsed_time}"

    def __init__(self, response: HttpResponse, strip_payload: str = None):
        self.status_code = response.status_code
        self.body_length = response.body_length
        self.body = response.response_content
        self.payload_to_strip = strip_payload
        
        normalized_response_headers = {k.lower(): v for k, v in response.headers.items()}
        self.headers = {
            selected_header.lower(): normalized_response_headers[selected_header.lower()].lower()
            for selected_header in SELECTED_HEADERS
            if selected_header.lower() in normalized_response_headers
        }
        self.body_hash = self._get_hashed_body()
        self.elapsed_time = response.elapsed_time

    def _get_normalized_body(self):
        if not self.headers.get("Content-Type"):
            content_type = "text/html"
        else:
            content_type = self.headers.get("Content-Type").split(";")[0]
        engine = NormalizationEngine(self.body, content_type.strip(), self.payload_to_strip)
        return engine.normalize()

    def _get_hashed_body(self):
        return sha256(self._get_normalized_body().encode('utf-8')).hexdigest()
