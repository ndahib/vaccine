from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Generator, List, Tuple
from vaccine.core.injector import replace_parameter
from vaccine.utils.common import Outcomes, ComparisonResult
from vaccine.core.http_client import HttpRequest
from vaccine.core.fingerprint import FingerPrint
from vaccine.core.comparator import comparator

@dataclass
class PayloadPair:
    """Structured data container for payloads to avoid raw string parsing later."""
    true_payload: str
    false_payload: str

@dataclass
class Finding:
    """
    A Finding dataclass describing the parameter, the exact payloads,
    the evidence (ComparisonResult), and the technique name.
    """
    parameter: str
    payloads: PayloadPair | None
    evidence: ComparisonResult | None
    technique_name: str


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
        """
        Extracts the target parameter value from the parsed URL query tuple structure.
        """
        query_list: List[Tuple[str, str]] = self.parsed_url.get("query", [])
        for key, value in query_list:
            if key == parameter_name:
                return value if value is not None else ""
        return ""

    def build_request(self, parameter_name: str) -> Generator[dict, None, None]:
        """
        Yields fully built request dictionaries for both conditions.
        Removes loops closures and lambdas to prevent reference bugs.
        """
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


class RequestFactory(ABC):
    techniques = {
        "boolean": BooleanRequestBuilder,
    }

    @staticmethod
    def create_request_builder(technique: str, parsed_url: dict) -> BooleanRequestBuilder:
        """Instantiates and returns the request builder class for the chosen SQLi technique."""
        builder_class = RequestFactory.techniques.get(technique)
        if not builder_class:
            raise ValueError("Unknown technique, maybe not implemented yet!")
        return builder_class(parsed_url)


def run_boolean(target_url: dict, parameter_name: str, method="GET") -> Finding:
    """
    Boolean-based SQL injection detection with true-first syntax filtering.
    
    Rule:
        For a given parameter, send a TRUE condition probe first. If it behaves 
        identically to the baseline page, fire the FALSE condition probe. If the 
        False response differs from the True response, the site is injectable.
    """
    builder = RequestFactory.create_request_builder("boolean", target_url)
    
    try:
        baseline_request = HttpRequest(target_url, method)
        baseline_response = baseline_request.send_request()
        baseline_fp = FingerPrint(baseline_response)
    except Exception:
        return Finding(parameter_name, None, None, "boolean")
        
    last_comparison_result = None

    for probe in builder.build_request(parameter_name):
        try:
            true_requester = HttpRequest(probe["true_request"], method)
            res_true = true_requester.send_request()
            res_true_fp = FingerPrint(res_true)
            
            true_baseline_comparison = comparator(res_true_fp, baseline_fp)
            
            if true_baseline_comparison.outcome != Outcomes.SAME:
                continue 
                
            false_requester = HttpRequest(probe["false_request"], method) 
            res_false = false_requester.send_request()
            res_false_fp = FingerPrint(res_false)
            
            last_comparison_result = comparator(res_false_fp, res_true_fp)
            
            if last_comparison_result.outcome == Outcomes.DIFFERENT:
                return Finding(
                    parameter=parameter_name, 
                    payloads=PayloadPair(true_payload=probe["true_val"], false_payload=probe["false_val"]), 
                    evidence=last_comparison_result, 
                    technique_name="boolean"
                )
                
        except Exception:
            # write in logger later 
            continue
    
    return Finding(
        parameter=parameter_name, 
        payloads=None, 
        evidence=last_comparison_result, 
        technique_name="boolean"
    )
