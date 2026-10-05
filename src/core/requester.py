import requests
from requests.exceptions import ConnectionError,  InvalidURL, TooManyRedirects, Timeout
from config import SUPPORTED_METHODS, TERMINAL_COLORS as COLOR, METHODS_WITH_BODY

class Requester:

    def __init__(self, url_components, method="GET", data=None):
        self.scheme = url_components.get('scheme', 'http')
        self.hostname = url_components.get('hostname', '')
        self.port = url_components.get('port', None)
        self.path = url_components.get('path', '')
        self.params = url_components.get('params', '')
        self.method = method
        self.query = url_components.get('query', [])
        self.data = data
        self.response = {
            "response_status_code": None,
            "response_content": None,
            "headers": None,
            "elapsed_time": None,
            "body_length": None
        }


    def construct_response(self, response):
        """
        Sets the response details from a requests.Response object.

        Args:
            response (requests.Response): The response object to extract details from.
        """
        self.response["response_status_code"] = response.status_code if response else None
        self.response["response_content"] = response.content if response else None
        self.response["headers"] = response.headers if response else None
        self.response["elapsed_time"] = response.elapsed.total_seconds() if response else None
        self.response["body_length"] = len(response.content) if response and response.content else 0
        return self.response

    def build_url(self):
        """
        Constructs the full URL from its components.

        Returns:
            str: The constructed URL.
        """
        url = f"{self.scheme}://{self.hostname}"
        if self.port:
            url += f":{self.port}"
        url += self.path
        if self.params:
            url += f";{self.params}"
        if self.query:
            url += f"?{'&'.join([f'{key}={value}' for key, value in self.query])}"
        return url

    def send_request(self):
        """
        Sends an HTTP request to the constructed URL using the specified method.

        Returns:
            requests.Response: The response object from the HTTP request.
        """
        method = self.method.upper()
        if method not in SUPPORTED_METHODS:
            raise ValueError(f"Unsupported HTTP method: {self.method}. Supported methods are: {SUPPORTED_METHODS}")
        if method in METHODS_WITH_BODY and not self.data:
            print(f"{COLOR['WARNING']}+ Missing payload: {METHODS_WITH_BODY} require a json payload as body.")
            exit(1)
        self.url = self.build_url()
        try:
            response = requests.request(self.method, self.url, data=self.data)
            return self.construct_response(response)

        except ConnectionError:
            print(f"{COLOR['ERROR']} + Failed to establish a connection. Please check your network or URL.")
        except InvalidURL:
            print(f"{COLOR['ERROR']} + The URL provided is invalid. Please check the URL format.")
        except TooManyRedirects:
            print(f"{COLOR['ERROR']} + Too many redirects. The URL may be redirecting in a loop.")
        except Timeout:
            print(f"{COLOR['ERROR']} + The request timed out. The server may be taking too long to respond.")
        except Exception as e:
            print(f"{COLOR['ERROR']} + An unexpected error occurred: {e}")
        return None