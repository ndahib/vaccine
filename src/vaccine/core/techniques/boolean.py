from dataclasses import dataclass, field
from typing import Generator, List, Tuple, Callable
from vaccine.core.injector import replace_parameter
from vaccine.utils.common import Outcomes, ComparisonResult, Finding
from vaccine.core.http_client import HttpRequest
from vaccine.core.fingerprint import FingerPrint
from vaccine.core.comparator import comparator
from vaccine.utils.exceptions import ErrorException

@dataclass
class PayloadPair:
    """Structured data container for payloads to avoid raw string parsing later."""
    true_payload: str
    false_payload: str

class BooleanRequestBuilder:
    TEMPLATES = [
        "{value}' AND {condition}-- -",
        "{value}\" AND {condition}-- -",
        "{value}) AND {condition}-- -",
        "{value} AND {condition}"
    ]

    CONDITIONS = {
        "true":  "1=1",
        "false": "1=2",
    }

    def __init__(self, parsed_url: dict, method: str = "GET", data: list[tuple[str, str]] | None = None):
        self.parsed_url = parsed_url
        self.method = method.upper()
        self.data = data or []

    def get_original_value(self, parameter_name: str) -> str:
        """Extracts the target parameter value from either the POST data or URL query."""
        source_list = self.data if self.method == "POST" else self.parsed_url.get("query", [])
        for key, value in source_list:
            if key == parameter_name:
                return value if value is not None else ""
        return ""

    def _replace_data_parameter(self, parameter_name: str, new_value: str) -> list[tuple[str, str]]:
        """Helper to swap a parameter value inside a POST body parameter tuple list."""
        return [(k, new_value) if k == parameter_name else (k, v) for k, v in self.data]

    def build_request(self, parameter_name: str) -> Generator[dict, None, None]:
        """Yields fully built payload variations depending on the request method."""
        original_value = self.get_original_value(parameter_name)

        for template in self.TEMPLATES:
            true_val = template.format(value=original_value, condition=self.CONDITIONS["true"])
            false_val = template.format(value=original_value, condition=self.CONDITIONS["false"])
            
            if self.method == "POST":
                yield {
                    "template": template,
                    "true_val": true_val,
                    "false_val": false_val,
                    "true_request": self.parsed_url,
                    "false_request": self.parsed_url,
                    "true_data": self._replace_data_parameter(parameter_name, true_val),
                    "false_data": self._replace_data_parameter(parameter_name, false_val)
                }
            else:
                yield {
                    "template": template,
                    "true_val": true_val,
                    "false_val": false_val,
                    "true_request": replace_parameter(self.parsed_url, parameter_name, true_val),
                    "false_request": replace_parameter(self.parsed_url, parameter_name, false_val),
                    "true_data": None,
                    "false_data": None
                }


def default_sender(parsed_url: dict, method: str = "GET", data: list[tuple[str, str]] | None = None):
    """Production default transport agent execution wrapper passing data safely."""
    req = HttpRequest(parsed_url, method=method, data=data)
    return req.send_request()


@dataclass
class BooleanEvidence:
    """Preserves full context of the three-way comparison for downstream diagnosis."""
    true_vs_baseline: ComparisonResult
    false_vs_baseline: ComparisonResult
    true_vs_false: ComparisonResult


def run_boolean(target_url: dict, parameter_name: str, method="GET", send_fn: Callable = default_sender) -> Finding:
    """Boolean-based SQL injection detection isolating True vs False outcomes directly."""
    
    context_data = None
    if hasattr(send_fn, '__self__') and hasattr(send_fn.__self__, 'data'):
        context_data = send_fn.__self__.data

    builder = BooleanRequestBuilder(target_url, method=method, data=context_data)
    original_val = builder.get_original_value(parameter_name)
    
    try:
        baseline_response = send_fn(target_url, method=method, data=context_data)
        baseline_fp = FingerPrint(baseline_response)
    except ErrorException as e:
        print(f"\n[DEBUG] Baseline failed with error: {e}\n")  # 👈 ADD THIS LINE
        return Finding(
            parameter=parameter_name, 
            payloads=None, 
            evidence=None, 
            technique_name="boolean", 
            error="baseline_failed"
        )
    
    for probe in builder.build_request(parameter_name):
        try:
            res_true = send_fn(probe["true_request"], method=method, data=probe["true_data"])
            res_true_fp = FingerPrint(res_true, original_value=original_val, injected_payload=probe["true_val"])
            
            res_false = send_fn(probe["false_request"], method=method, data=probe["false_data"])
            res_false_fp = FingerPrint(res_false, original_value=original_val, injected_payload=probe["false_val"])
            
            true_vs_baseline = comparator(res_true_fp, baseline_fp)
            false_vs_baseline = comparator(res_false_fp, baseline_fp)
            true_vs_false = comparator(res_true_fp, res_false_fp)
            
            if (true_vs_baseline.outcome == Outcomes.SAME and 
                false_vs_baseline.outcome == Outcomes.DIFFERENT and
                true_vs_false.outcome == Outcomes.DIFFERENT):
                
                evidence_pack = BooleanEvidence(
                    true_vs_baseline=true_vs_baseline,
                    false_vs_baseline=false_vs_baseline,
                    true_vs_false=true_vs_false
                )
                
                return Finding(
                    parameter=parameter_name,
                    payloads=PayloadPair(true_payload=probe["true_val"], false_payload=probe["false_val"]),
                    evidence=evidence_pack,
                    technique_name="boolean"
                )
                
        except ErrorException:
            continue
            
    return Finding(parameter=parameter_name, payloads=None, evidence=None, technique_name="boolean")
