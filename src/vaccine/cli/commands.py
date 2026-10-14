from vaccine.core.parser import URLParser
from vaccine.core.http_client import HttpRequest
from vaccine.config import TERMINAL_COLORS as COLOR
from vaccine.utils.exceptions import ErrorException
from vaccine.core.fingerprint import FingerPrint
from vaccine.core.comparator import comparator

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
    print(f"Parsed URL Components: {url_components}")
    requester = HttpRequest(url_components, method=method)
    print(f"{COLOR['INFO']} + Starting sending request to the target URL... + {COLOR['RESET']}")

    # creating probe
    probe_url = url + "'AND 1=1"
    probe_url_components = url_parser.vaccine_parser()
    probe_requester = HttpRequest(probe_url_components, method=method)

    try:
        response = requester.send_request()
        probe_response = probe_requester.send_request()
        print("response:", response)
        baseline_fingerprint = FingerPrint(response)
        probe_fingerprint = FingerPrint(probe_response)
        print("--->the result of comparison", comparator(baseline_fingerprint, probe_fingerprint))
    except ErrorException as e:
        print(f"{COLOR['ERROR']}{str(e)}{COLOR['RESET']}")
    except Exception as e:
        print(f"{COLOR['ERROR']} {str(e)}")
