
import logging

from vaccine.core.parser import URLParser
from vaccine.common_config import TERMINAL_COLORS as COLOR
from vaccine.utils.exceptions import ErrorException
from vaccine.core.techniques.boolean import run_boolean
from vaccine.core.techniques.error import run_error

logger = logging.getLogger(__name__)


def vaccine_scanner(
    url: str,
    output: str,
    context,
    parameter: str | None = None,
    technique: str | None = None,
) -> None:
    """
    Scan query parameters using boolean-based, error-based,
    or both SQL injection techniques.
    """
    try:
        url_components = URLParser(url).vaccine_parser()
        query_parameters = url_components.get("query") or []

        if parameter:
            target_parameters = [parameter]
        else:
            target_parameters = list(dict.fromkeys(
                item[0] for item in query_parameters
            ))

        if not target_parameters:
            print(
                f"{COLOR['ERROR']}[!] No query parameters to scan."
                f"{COLOR['RESET']}"
            )
            return

        techniques = {
            "boolean": run_boolean,
            "error": run_error,
        }

        selected_techniques = (
            [technique] if technique else list(techniques.keys())
        )

        send_fn = context.get_sender()

        for param in target_parameters:
            print(
                f"\n{COLOR['INFO']}[*] Scanning parameter: "
                f"'{param}'...{COLOR['RESET']}"
            )

            for technique_name in selected_techniques:
                runner = techniques[technique_name]

                print(
                    f"\n{COLOR['INFO']}[*] Technique: "
                    f"{technique_name}{COLOR['RESET']}"
                )

                finding = runner(
                    target_url=url_components,
                    parameter_name=param,
                    method=context.method,
                    send_fn=send_fn,
                )

                is_vulnerable = finding.payloads is not None

                print("\n--- RESULT ---")
                print(f"Technique:  {technique_name}")
                print(f"Parameter:  {finding.parameter}")
                print(f"Vulnerable: {is_vulnerable}")

                if is_vulnerable:
                    print(
                        f"Payloads: {finding.payloads}"
                    )

                    if output:
                        with open(output, "a", encoding="utf-8") as file:
                            file.write(
                                f"Technique: {technique_name}\n"
                                f"Vulnerable parameter: {param}\n"
                                f"Payloads: {finding.payloads}\n\n"
                            )
                else:
                    print(f"Error: {finding.error}")

    except ErrorException as exc:
        logger.exception("Scanner error")
        print(
            f"{COLOR['ERROR']}[!] Scanner Exception: "
            f"{exc}{COLOR['RESET']}"
        )
    except (OSError, ValueError) as exc:
        logger.exception("Scanner execution error")
        print(
            f"{COLOR['ERROR']}[!] Scanner error: "
            f"{exc}{COLOR['RESET']}"
        )
