
import logging
import re
from typing import Any, Callable, Generator

from vaccine.core.injector import replace_parameter
from vaccine.core.fingerprint import FingerPrint
from vaccine.core.comparator import comparator
from vaccine.utils.common import Outcomes, Finding
from vaccine.utils.exceptions import ErrorException

logger = logging.getLogger(__name__)


DBMS_ERROR_PATTERNS = {
    "mysql": re.compile(
        r"You have an error in your SQL syntax|"
        r"SQL syntax.*MySQL|"
        r"MySQLSyntaxErrorException|"
        r"mysql_fetch_(?:array|assoc|row)|"
        r"mysqli?_query\(",
        re.IGNORECASE,
    ),
    "postgresql": re.compile(
        r"PostgreSQL.*ERROR|"
        r"pg_query\(\):|"
        r"unterminated quoted string|"
        r"syntax error at or near",
        re.IGNORECASE,
    ),
    "sql_server": re.compile(
        r"Unclosed quotation mark after the character string|"
        r"Microsoft OLE DB Provider for SQL Server|"
        r"SqlException|"
        r"SQL Server.*(?:error|exception)",
        re.IGNORECASE,
    ),
    "oracle": re.compile(
        r"\bORA-\d{5}\b|"
        r"Oracle error|"
        r"OracleDriver",
        re.IGNORECASE,
    ),
    "sqlite": re.compile(
        r"SQLite/JDBCDriver|"
        r"SQLiteException|"
        r"sqlite3\.OperationalError|"
        r"near .{1,80}: syntax error",
        re.IGNORECASE,
    ),
}


class ErrorRequestBuilder:
    """Build controlled syntax probes for a selected query parameter."""

    TEMPLATES = (
        "{value}'",
        '{value}"',
        "{value}')",
        '{value}"',
    )

    def __init__(self, parsed_url: dict):
        self.parsed_url = parsed_url

    def get_original_value(self, parameter_name: str) -> str:
        for key, value in self.parsed_url.get("query", []):
            if key == parameter_name:
                return "" if value is None else str(value)
        return ""

    def build_request(
        self, parameter_name: str
    ) -> Generator[dict[str, Any], None, None]:
        original_value = self.get_original_value(parameter_name)

        for template in self.TEMPLATES:
            probe_value = template.format(value=original_value)

            yield {
                "template": template,
                "probe_val": probe_value,
                "probe_request": replace_parameter(
                    self.parsed_url,
                    parameter_name,
                    probe_value,
                ),
            }


def _response_text(response: Any) -> str:
    """Return response content as text, handling bytes safely."""
    content = response.response_content

    if isinstance(content, bytes):
        return content.decode("utf-8", errors="replace")

    return str(content or "")


def _find_db_errors(body: str) -> dict[str, str]:
    """Return matching database families and a short matched signature."""
    matches = {}

    for family, pattern in DBMS_ERROR_PATTERNS.items():
        match = pattern.search(body)
        if match:
            matches[family] = match.group(0)[:160]

    return matches


def run_error(
    target_url: dict,
    parameter_name: str,
    method: str = "GET",
    send_fn: Callable | None = None,
) -> Finding:
    """
    Detect error-based SQL injection using a baseline and syntax probes.

    A changed status code or response fingerprint alone is not considered
    sufficient evidence of SQL injection.
    """
    if send_fn is None:
        raise ValueError("A valid request sending function is required.")

    builder = ErrorRequestBuilder(target_url)

    query_parameters = target_url.get("query") or []
    if not any(key == parameter_name for key, _ in query_parameters):
        return Finding(
            parameter=parameter_name,
            payloads=None,
            evidence={"reason": "parameter not found in query"},
            technique_name="error",
        )

    original_value = builder.get_original_value(parameter_name)

    try:
        baseline_response = send_fn(target_url, method)
        baseline_fp = FingerPrint(baseline_response)
        baseline_body = _response_text(baseline_response)
        baseline_errors = _find_db_errors(baseline_body)
    except ErrorException as exc:
        logger.warning("Error-technique baseline request failed: %s", exc)
        return Finding(
            parameter=parameter_name,
            payloads=None,
            evidence={
                "status": "inconclusive",
                "reason": "baseline request failed",
            },
            technique_name="error",
        )

    failed_probes = []

    for probe in builder.build_request(parameter_name):
        try:
            probe_response = send_fn(probe["probe_request"], method)

            probe_fp = FingerPrint(
                probe_response,
                original_value=original_value,
                injected_payload=probe["probe_val"],
            )

            comparison = comparator(baseline_fp, probe_fp)
            probe_body = _response_text(probe_response)
            probe_errors = _find_db_errors(probe_body)

            new_db_errors = {
                family: signature
                for family, signature in probe_errors.items()
                if family not in baseline_errors
            }

            if new_db_errors:
                evidence = {
                    "status": "positive",
                    "matched_template": probe["template"],
                    "injected_payload": probe["probe_val"],
                    "baseline_status": baseline_response.status_code,
                    "probe_status": probe_response.status_code,
                    "new_db_errors": new_db_errors,
                    "probe_returned_500": (
                        probe_response.status_code == 500
                    ),
                    "comparison_outcome": comparison.outcome.value,
                }

                return Finding(
                    parameter=parameter_name,
                    payloads=[probe["probe_val"]],
                    evidence=evidence,
                    technique_name="error",
                )

        except ErrorException as exc:
            failed_probes.append({
                "template": probe["template"],
                "reason": str(exc),
            })
            logger.debug(
                "Error probe failed for parameter %s: %s",
                parameter_name,
                exc,
            )
            continue

    if failed_probes:
        status = "inconclusive"
        reason = "one or more probes failed; no new database error confirmed"
    else:
        status = "negative"
        reason = "no new database error signature detected"

    return Finding(
        parameter=parameter_name,
        payloads=None,
        evidence={
            "status": status,
            "reason": reason,
            "baseline_db_errors": baseline_errors,
            "failed_probes": failed_probes,
        },
        technique_name="error",
    )
