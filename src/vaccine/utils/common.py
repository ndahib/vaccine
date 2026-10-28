from enum import Enum
from typing import List
from dataclasses import dataclass, field
from vaccine.core.fingerprint import FingerPrint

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

@dataclass
class Finding:
    """Describes the target parameter, exact payloads, multi-gate evidence, and error telemetry."""
    parameter: str
    payloads: PayloadPair | None
    evidence: BooleanEvidence | None
    technique_name: str
    error: str | None = None