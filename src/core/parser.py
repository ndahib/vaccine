from urllib.parse import urlparse, unquote_plus
from dataclasses import dataclass
import uuid

class URLParser:

    def __init__(self, url : str):
        self.query_params = []
        self.path_params = []
        self.host = ''
        self.port = ''

    @staticmethod
    def is_valid_uuid(val):
        try:
            uuid.UUID(str(val))
            return True
        except ValueError:
            return False

    def __parse_parameters(self, path: str):
        """
        Parses the parameters from the given path and returns them as a list
        """
        params = []

        if path:
            parts = path.split('/')
            for part in parts:
                if part and (part.isdigit() or self.is_valid_uuid(part)):
                    params.append(part)
        return params


    def __parse_query_params(self, query: str):
        """
        Parses the query parameters from the given query string and returns them as a tuple of key-value pairs.
        """
        for i in query.split('&'):
            if '=' in i:
                key, value = i.split('=', 1)
                self.query_params.append((key, value))

    def vaccine_parser(self, url: str):
        """
        Parses the target URL and extracts its components.

        Args:
            url (str): The target URL to parse.

        Returns:
            dict: A dictionary containing the parsed URL components.
        """


        parsed_url = urlparse(url)
        self.path_params = self.__parse_parameters(parsed_url.path)
        self.host = parsed_url.netloc.split(':')[0] if ':' in parsed_url.netloc else parsed_url.netloc
        self.port = parsed_url.netloc.split(':')[1] if ':' in parsed_url.netloc else ''
 
        self.__parse_query_params(parsed_url.query)
        self.query_params = [(unquote_plus(k), unquote_plus(v)) for k, v in self.query_params]
        return {
            "scheme": parsed_url.scheme,
            "netloc": parsed_url.netloc,
            "path": parsed_url.path,
            "params": self.path_params,
            "query": self.query_params,
            "fragment": parsed_url.fragment,
            "host": self.host,
            "port": self.port
        }