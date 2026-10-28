import logging

from vaccine.core.parser import URLParser
from vaccine.common_config import TERMINAL_COLORS as COLOR
from vaccine.utils.exceptions import ErrorException
from vaccine.core.techniques.boolean import run_boolean
from vaccine.core.techniques.error import run_error
from vaccine.core.extractor import run_extractor  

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
    or both SQL injection techniques. Performs complete data extraction
    if a vulnerability is discovered.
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

                # --- PHASE 1: DETECTION ---
                finding = runner(
                    target_url=url_components,
                    parameter_name=param,
                    method=context.method,
                    send_fn=send_fn,
                )

                is_vulnerable = finding.payloads is not None

                print("\n--- DETECTION RESULT ---")
                print(f"Technique:  {technique_name}")
                print(f"Parameter:  {finding.parameter}")
                print(f"Vulnerable: {is_vulnerable}")

                if is_vulnerable:
                    print(f"Payloads: {finding.payloads}")

                    if output:
                        with open(output, "a", encoding="utf-8") as file:
                            file.write(
                                f"Technique: {technique_name}\n"
                                f"Vulnerable parameter: {param}\n"
                                f"Payloads: {finding.payloads}\n\n"
                            )

                    # --- PHASE 2: EXTRACTION ---
                    if technique_name == "boolean":
                        print(f"\n{COLOR['INFO']}[*] Launching Data Extraction Pipeline...{COLOR['RESET']}")
                        
                        extracted_dump = run_extractor(
                            target_url=url_components,
                            parameter_name=param,
                            method=context.method,
                            send_fn=send_fn,
                            finding=finding
                        )
                        
                        if extracted_dump:
                            print("\n--- EXTRACTED DATA DUMP ---")
                            print(extracted_dump)
                            print("---------------------------\n")
                            
                            if output:
                                with open(output, "a", encoding="utf-8") as file:
                                    file.write(f"--- EXTRACTED DATA DUMP ---\n{extracted_dump}\n\n")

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
