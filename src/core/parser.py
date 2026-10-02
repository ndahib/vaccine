from urllib.parse import urlparse
from dataclasses import dataclass

class URLParser:

    def __init__(self, url : str):
        self.query_params = {}
        self.url = url

    def extract_query_params(self, url):
        """
        Extracts query parameters from the given URL and stores them in a dictionary.

        Args:
            url (str): The target URL to extract query parameters from.
        """

    @staticmethod
    def vaccine_parser(url: str):
    """
    Parses the target URL and extracts its components.

    Args:
        url (str): The target URL to parse.

    Returns:
        dict: A dictionary containing the parsed URL components.
    """

    self.url = unquote(url)
    parsed_url = urlparse(url)
    self.query_params = dict([param.split('=') for param in parsed_url.query.split('&') if '=' in param])
    print("Scheme:", parsed_url.scheme)
    print("Netloc:", parsed_url.netloc)
    print("Path:", parsed_url.path)
    print("Params:", parsed_url.params)
    print("Query:", parsed_url.query)
    print("Fragment:", parsed_url.fragment)

    
    return {
        "scheme": parsed_url.scheme,
        "netloc": parsed_url.netloc,
        "path": parsed_url.path,
        "params": parsed_url.params,
        "query": parsed_url.query,
        "fragment": parsed_url.fragment
    }