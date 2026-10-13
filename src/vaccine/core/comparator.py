from vaccine.core.fingerprint import FingerPrint
from vaccine.core.config import POSSIBLE_DIFFERENCES
@dataclass
class ComparisonResult:
    outcome: str
    baseline_fp: FingerPrint
    probe_fp: FingerPrint
    observed_differences: list[POSSSIBLE_DIFFERENCE] 

def comparator(baseline_fp : FingerPrint , probe_fp: FingerPrint, ) -> ComparisonResult:
    """
        The comparator measures differences. It must not independently declare a website vulnerable.

        Args: baseline and probe responses, together with comparison configuration.

        Return : fingerprints, observed differences, and a `same`, `different`, or `uncertain` comparison outcome.
    """
    comparison_result
    if not self.probe:
        return outcomes.UNCERTAIN
    if self.fingerprint_baseline == self.fingerprint_probe:
        return outcomes.SAME 
    elif self.baseline.status_code != self.probe.status_code or 
        (self.baseline.status_code == self.probe.status_code and 
        self.baseline.headers == self.probe.headers and 
        self.fingeprint_baseline != self.fingerprint_probe):
        return outcomes.DIFFERENT
    else:
        return outcomes.UNCERTAIN
