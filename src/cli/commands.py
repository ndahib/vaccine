from core.parser import URLParser
from core.requester import HttpRequest
from config import TERMINAL_COLORS as COLOR
from utils.exceptions import ErrorException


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
    print("--> Starting sending request to the target URL...")

    try:
        response = requester.send_request()
        print("response:", response)
    except ErrorException as e:
        print(f"{COLOR['ERROR']}{e.error_message}{COLOR['RESET']}")
    except Exception as e:
        print(f"{COLOR['ERROR']}{e}")
