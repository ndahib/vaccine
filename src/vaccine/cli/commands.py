import logging
from vaccine.core.parser import URLParser
from vaccine.config import TERMINAL_COLORS as COLOR, MAX_CHECKS
from vaccine.utils.exceptions import ErrorException
from vaccine.core.techniques.boolean import run_boolean

logger = logging.getLogger(__name__)

def vaccine_scanner(url: str, output: str, method: str = "GET") -> None:
    """
    Scans a web application URL for SQL injection vulnerabilities.

    Parses the target URL and executes automated payload tests to detect 
    Boolean-based vulnerabilities across available parameters.
    """
    try:
        url_components = URLParser(url).vaccine_parser()

        target_parameters = [item[0] for item in url_components.get("query")]
        print("target_parameter", target_parameters)

        
        for param in target_parameters:
            count = 0
            print(f"\n{COLOR['INFO']}[*] Scanning parameter: '{param}'...{COLOR['RESET']}")
            
            while count < MAX_CHECKS:
                finding = run_boolean(url_components, param)
                
                print("\n--- RESULT ---")
                print(f"Parameter:  {finding.parameter}")
                
                is_vulnerable = finding.payloads is not None
                print(f"Vulnerable: {is_vulnerable}")
                
                if is_vulnerable:
                    print(f"True Payload:  {finding.payloads.true_payload}")
                    print(f"False Payload: {finding.payloads.false_payload}")
                    
                    if output:
                        with open(output, "a", encoding="utf-8") as f:
                            f.write(f"Vulnerable Parameter: {param}\nTrue: {finding.payloads.true_payload}\n\n")
                    break
                else:
                    print(f"Error:      {finding.error}")
                    
                count += 1

    except ErrorException as e:
        print(f"{COLOR['ERROR']}[!] Scanner Exception: {str(e)}{COLOR['RESET']}")
    except Exception as e:
        print(f"{COLOR['ERROR']}[!] Unexpected runtime error: {str(e)}{COLOR['RESET']}")
