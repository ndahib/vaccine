import requests
from requests.exceptions import ConnectionError,  InvalidURL, TooManyRedirects, Timeout
from vaccine.common_config import SUPPORTED_METHODS, METHODS_WITH_BODY
from urllib.parse import urlunsplit, quote_plus
from vaccine.utils.exceptions import ErrorException
    

class HttpResponse:
    def __init__(self, response):
        self.status_code = response.status_code
        self.response_content = response.content
        self.headers = response.headers
        self.elapsed_time = response.elapsed.total_seconds()
        self.body_length = len(response.content)

    def __repr__(self):
        return (f"<HttpResponse status={self.status_code} "
                f"length={self.body_length} time={self.elapsed_time}>")

class HttpRequest:
    def __init__(
        self,
        url_components,
        method="GET",
        data=None,
        headers=None,
        cookies=None,
        timeout=10,
        allow_redirects=True,
    ):
        self.scheme = url_components.get("scheme", "http")
        self.hostname = url_components.get("hostname", "")
        self.port = url_components.get("port")
        self.path = url_components.get("path", "")
        self.params = url_components.get("params", "")
        self.method = method
        self.query = url_components.get("query", [])
        self.fragment = url_components.get("fragment", "")
        self.data = data
        self.headers = headers or {}
        self.cookies = cookies or {}
        self.timeout = timeout
        self.allow_redirects = allow_redirects

    
    def __build_url(self):
        """
        Construct the full URL from its components.

        Returns:
            str: The constructed  URL
        """
        netloc = f"{self.hostname}:{self.port}" if self.port else f"{self.hostname}"
        query_parts = []
        if self.query:
            for key, value in self.query:
                encoded_key = quote_plus(str(key))
                if value is None:
                    query_parts.append(encoded_key)
                else:
                    query_parts.append(f"{encoded_key}={quote_plus(str(value))}")
        
        query_str = "&".join(query_parts)
        return urlunsplit((self.scheme, netloc, self.path, query_str, self.fragment))
    
    def send_request(self):
        """
        Sends an HTTP request to the constructed URL using the specified method.

        Returns:
            HttpResponse object that conains the elements 
        """
        method = self.method.upper()
        if method not in SUPPORTED_METHODS:
            raise ValueError(f"Unsupported HTTP method: {self.method}. Supported methods are: {SUPPORTED_METHODS}")
        if method in METHODS_WITH_BODY and not self.data:
            raise ErrorException(f"Missing payload: {METHODS_WITH_BODY} require a payload as body.")

        url = self.__build_url()
        print(f"[DEBUG] Sending {method} to URL: {url}")  # 👈 Add this
        print(f"[DEBUG] Data: {self.data}")                    # 👈 Add this
        print(f"[DEBUG] Headers: {self.headers}")              # 👈 Add this
        print(f"[DEBUG] Cookies: {self.cookies}")              # 👈 Add this
        try:
            response = requests.request(
                method,
                url=url,
                data=self.data,
                headers=self.headers,
                cookies=self.cookies,
                timeout=self.timeout,
                allow_redirects=self.allow_redirects,
            )
            return HttpResponse(response)

        except ConnectionError:
            raise ErrorException(f"Failed to establish a connection. Please check your network or URL.")
        except InvalidURL:
            raise ErrorException(f"The URL provided is invalid. Please check the URL format.")
        except TooManyRedirects:
            raise ErrorException(f"Too many redirects. The URL may be redirecting in a loop.")
        except Timeout:
            raise ErrorException(f"The request timed out. The server may be taking too long to respond.")
    