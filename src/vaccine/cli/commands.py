import logging
from vaccine.core.parser import URLParser
from vaccine.common_config import TERMINAL_COLORS as COLOR
from vaccine.utils.exceptions import ErrorException
from vaccine.core.techniques.boolean import run_boolean

logger = logging.getLogger(__name__)

def vaccine_scanner(
    url: str,
    output: str,
    context,
    parameter: str | None = None,
) -> None:
    """
    Parse the target URL and scan selected query parameters
    for boolean-based SQL injection.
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

        send_fn = context.get_sender()

        for param in target_parameters:
            print(
                f"\n{COLOR['INFO']}[*] Scanning parameter: "
                f"'{param}'...{COLOR['RESET']}"
            )

            finding = run_boolean(
                target_url=url_components,
                parameter_name=param,
                method=context.method,
                send_fn=send_fn,
            )

            print("\n--- RESULT ---")
            print(f"Parameter:  {finding.parameter}")

            is_vulnerable = finding.payloads is not None
            print(f"Vulnerable: {is_vulnerable}")

            if is_vulnerable:
                print(f"True Payload:  {finding.payloads.true_payload}")
                print(f"False Payload: {finding.payloads.false_payload}")

                if output:
                    with open(output, "a", encoding="utf-8") as file:
                        file.write(
                            f"Vulnerable Parameter: {param}\n"
                            f"True: {finding.payloads.true_payload}\n"
                            f"False: {finding.payloads.false_payload}\n\n"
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
