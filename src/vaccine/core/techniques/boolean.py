from dataclasses import dataclass
from typing import Generator, List, Tuple, Callable
from vaccine.core.injector import replace_parameter
from vaccine.utils.common import Outcomes, ComparisonResult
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

    def __init__(self, parsed_url: dict):
        self.parsed_url = parsed_url

    def get_original_value(self, parameter_name: str) -> str:
        """Extracts the target parameter value from the parsed URL query tuple structure."""
        query_list: List[Tuple[str, str]] = self.parsed_url.get("query", [])
        for key, value in query_list:
            if key == parameter_name:
                return value if value is not None else ""
        return ""

    def build_request(self, parameter_name: str) -> Generator[dict, None, None]:
        """Yields fully built request dictionaries for both conditions."""
        original_value = self.get_original_value(parameter_name)

        for template in self.TEMPLATES:
            true_val = template.format(value=original_value, condition=self.CONDITIONS["true"])
            false_val = template.format(value=original_value, condition=self.CONDITIONS["false"])
            
            true_request = replace_parameter(self.parsed_url, parameter_name, true_val)
            false_request = replace_parameter(self.parsed_url, parameter_name, false_val)

            yield {
                "template": template,
                "true_val": true_val,
                "false_val": false_val,
                "true_request": true_request,
                "false_request": false_request
            }


def default_sender(parsed_url: dict, method: str):
    """Production default transport agent execution wrapper."""
    req = HttpRequest(parsed_url, method)
    return req.send_request()



@dataclass
class PayloadPair:
    """Structured data container for payloads to avoid raw string parsing later."""
    true_payload: str
    false_payload: str

@dataclass
class BooleanEvidence:
    """Preserves full context of the three-way comparison for downstream diagnosis."""
    true_vs_baseline: ComparisonResult
    false_vs_baseline: ComparisonResult
    true_vs_false: ComparisonResult

@dataclass
class Finding:
    """Describes the target parameter, exact payloads, multi-gate evidence, and error telemetry."""
    parameter: str
    payloads: PayloadPair | None
    evidence: BooleanEvidence | None
    technique_name: str
    error: str | None = None

# =============================================================================
# Helper Function
# =============================================================================
def get_query_val(url_parsed, parameter_name):
    query_list = url_parsed.get('query', [])
    query_dict = dict(query_list)
    return query_dict.get(parameter_name)


def run_boolean(target_url: dict, parameter_name: str, method="GET", send_fn: Callable = default_sender) -> Finding:
    """
    Boolean-based SQL injection detection isolating True vs False outcomes directly.
    
    Strict Three-Way Verification Rule:
    1. True probe MUST structurally match the baseline (proves no blind parameter reflection noise).
    2. False probe MUST structurally differ from the baseline (proves page state modification).
    3. True probe MUST structurally differ from the False probe (proves delta isn't transitivity noise).
    """
    builder = BooleanRequestBuilder(target_url)
    
    try:
        baseline_response = send_fn(target_url, method)
        baseline_fp = FingerPrint(baseline_response, strip_payload=get_query_val(target_url, parameter_name))
    except ErrorException:
        return Finding(
            parameter=parameter_name, 
            payloads=None, 
            evidence=None, 
            technique_name="boolean", 
            error="baseline_failed"
        )
    
    for probe in builder.build_request(parameter_name):
        try:
            res_true = send_fn(probe["true_request"], method)

            res_true_fp = FingerPrint(res_true, strip_payload=get_query_val(probe["true_request"], parameter_name))
            
            res_false = send_fn(probe["false_request"], method)
            res_false_fp = FingerPrint(res_false, strip_payload=get_query_val(probe["false_request"], parameter_name))
            
            true_vs_baseline = comparator(res_true_fp, baseline_fp)
            false_vs_baseline = comparator(res_false_fp, baseline_fp)
            
            true_vs_false = comparator(res_true_fp, res_false_fp)
            
             # 👇 ADD THESE THREE LINES 👇

            print(f"Baseline Length: {baseline_fp.body_length}, Hash: {baseline_fp.body_hash[:8]}")
            print(f"True Length:     {res_true_fp.body_length}, Hash: {res_true_fp.body_hash[:8]}")
            print(f"GATE 1 (True vs Baseline):  {true_vs_baseline.outcome}")
            print(f"GATE 2 (False vs Baseline): {false_vs_baseline.outcome}")
            print(f"GATE 3 (True vs False):     {true_vs_false.outcome}")
            # 👆 --------------------- 👆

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
            # TODO : logger
            continue
            
    return Finding(parameter=parameter_name, payloads=None, evidence=None, technique_name="boolean")
