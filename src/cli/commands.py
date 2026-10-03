from urllib.parse import urlparse
from core.parser import URLParser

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
    url_components = url_parser.vaccine_parser(url)
    print("Parsed URL Components:", url_components)

