from vaccine.core.parser import URLParser
from vaccine.core.http_client import HttpRequest
from vaccine.config import TERMINAL_COLORS as COLOR
from vaccine.utils.exceptions import ErrorException
from vaccine.core.fingerprint import FingerPrint
from vaccine.core.comparator import comparator
from vaccine.core.techniques.boolean import run_boolean

cookies = "PHPSESSID=js3lvm0dhrrb7hsvl3tgfv1cn3; security=low"

headers = {
    "Cookie": cookies
}

def vaccine_scanner(url, output, method="GET"):
    """
    Scans a web application URL for SQL injection vulnerabilities.

    Parses the target URL and executes automated payload tests (Union and
    Error-based) to detect vulnerabilities. If a vulnerability is found,
    it extracts the database contents and saves them to an output file.

    Args:
        url (str): The target URL to scan.
        output (str): The file path where extracted data will be saved.
        method (str): The HTTP request method to use ('GET' or 'POST').

    Returns:
        None
    """
    url_parser = URLParser(url)
    url_components = url_parser.vaccine_parser()
    parsed_url = URLParser(url).vaccine_parser()

    print("--- SENDING BASELINE REQUEST ---")
    req = HttpRequest(parsed_url, method="GET", headers=headers)
    resp = req.send_request()

    print(f"Status Code: {resp.status_code}")
    print(f"Body Length: {resp.body_length}")
    print(f"First 500 chars of body:\n{resp.response_content[:500].decode('utf-8', errors='replace')}")

    try:
        finding = run_boolean(url_components, "id")

        print("\n--- RESULT ---")
        print(f"Parameter: {finding.parameter}")
        print(f"Vulnerable: {finding.payloads is not None}")
        if finding.payloads:
            print(f"True Payload:  {finding.payloads.true_payload}")
            print(f"False Payload: {finding.payloads.false_payload}")
        else:
            print(f"Error: {finding.error}")
    except ErrorException as e:
        print(f"{COLOR['ERROR']}{str(e)}{COLOR['RESET']}")
    except Exception as e:
        print(f"{COLOR['ERROR']} {str(e)}")
