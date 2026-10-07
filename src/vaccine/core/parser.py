from urllib.parse import urlparse, unquote_plus


class URLParser:
    def __init__(self, url: str):
        self.parsed_url = urlparse(url)

    def __parse_query_params(self, query: str):
        """
        Parses the query parameters from the given query string,
        and returns them as a tuple of key-value pairs.
        """

        self.query_params = []
        for i in query.split("&"):
            key = None
            value = None
            if "=" in i:
                key, value = i.split("=", 1)
            elif i:
                key, value = i, None
            if key:
                self.query_params.append(
                    (unquote_plus(key), unquote_plus(value)
                        if value is not None else None))

    def vaccine_parser(self):
        """
        Parses the target URL and extracts its components.

        Returns:
            dict: A dictionary containing the parsed URL components.
        """

        self.__parse_query_params(self.parsed_url.query)

        return {
            "scheme": self.parsed_url.scheme,
            "hostname": self.parsed_url.hostname,
            "port": self.parsed_url.port,
            "path": self.parsed_url.path,
            "params": self.parsed_url.params,
            "query": self.query_params,
            "fragment": self.parsed_url.fragment
        }
