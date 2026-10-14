from vaccine.core.fingerprint import FingerPrint
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional

class Outcomes(Enum):
    SAME = "same"
    UNCERTAIN = "uncertain"
    DIFFERENT = "different"

@dataclass
class ComparisonResult:
    outcome: Outcomes
    baseline_fp: Optional[FingerPrint]
    probe_fp: Optional[FingerPrint]
    observed_differences: List[str] = field(default_factory=list)

def comparator(baseline_fp: Optional[FingerPrint], probe_fp: Optional[FingerPrint]) -> ComparisonResult:
    """The comparator measures differences. It must not independently declare a website vulnerable.

    Args: 
        baseline_fp: Baseline fingerprint response.
        probe_fp: Probe fingerprint response.
        
    Return: 
        ComparisonResult containing fingerprints, observed differences, and an outcome.
    """

    comparison_result = ComparisonResult(
        outcome=Outcomes.SAME,
        baseline_fp=baseline_fp,
        probe_fp=probe_fp,
        observed_differences=[]
    )

    if not probe_fp:
        comparison_result.observed_differences.append("probe missing")
        comparison_result.outcome = Outcomes.UNCERTAIN
        return comparison_result
    if not baseline_fp:
        comparison_result.observed_differences.append("baseline missing")
        comparison_result.outcome = Outcomes.UNCERTAIN
        return comparison_result
    if baseline_fp.status_code != probe_fp.status_code:
        comparison_result.outcome = Outcomes.DIFFERENT
        comparison_result.observed_differences.append("status code changed")
    if baseline_fp.body_hash != probe_fp.body_hash:
        comparison_result.outcome = Outcomes.DIFFERENT
        comparison_result.observed_differences.append("body hash changed")
        
    if baseline_fp.headers != probe_fp.headers:
        comparison_result.outcome = Outcomes.DIFFERENT
        comparison_result.observed_differences.append("headers changed")

    return comparison_result