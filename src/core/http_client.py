import requests
from requests.exceptions import ConnectionError,  InvalidURL, TooManyRedirects, Timeout
from config import SUPPORTED_METHODS, TERMINAL_COLORS as COLOR, METHODS_WITH_BODY

class ErrorException(Exception):
    erro_message ="An unexpected error occurred"

    def __init__(self, e, message=error_message):
        self.error_message = message

    

class HttpResponse:
    def __init__(self, response):
        self.response_status_code = response.status_code
        self.response_content = response.content
        self.headers = response.headers
        self.elapsed_time = response.elapsed.total_seconds()
        self.body_length = len(response.content)

    def __repr__(self):
        return (f"<HttpResponse status={self.response_status_code} "
                f"length={self.body_length} time={self.elapsed_time}>")

class HttpRequest:
    def __init__(self, url_components, method="GET", data=None):
        self.scheme = url_components.get('scheme', 'http')
        self.hostname = url_components.get('hostname', '')
        self.port = url_components.get('port', None)
        self.path = url_components.get('path', '')
        self.params = url_components.get('params', '')
        self.method = method
        self.query = url_components.get('query', [])
        self.fragement = url_components.get('fragement', '')
        self.data = data
    
    def __build_url(self):
        """
        Construct the full URL from its components.

        Returns:
            str: The constructed  URL
        """
        netloc = f"{self.scheme}://{self.hostname}:{self.port}" if self.port else  f"{self.scheme}://{self.hostname}
            query_parts = []
        if self.query:
            for key, value in self.query:
                encoded_key = quote_plus(str(key))
                if value is None:
                    query_parts.append(encoded_key)
                else:
                    query_parts.append(f"{encoded_key}={quote_plus(str(value))}")
        
        query_str = "&".join(query_parts)
        full_url = urlunsplit(netloc, self.path, query_str, self.fragment)


    def send_request(self):
        """
        Sends an HTTP request to the constructed URL using the specified method.

        Returns:
            HttpRequest object that conains the elements 
        """
        method = self.method.upper()
        if method not in SUPPORTED_METHODS:
            raise ValueError(f"Unsupported HTTP method: {self.method}. Supported methods are: {SUPPORTED_METHODS}")
        if method in METHODS_WITH_BODY and not self.data:
            raise ErrorException(f"Missing payload: {METHODS_WITH_BODY} require a json payload as body.")

        self.url = build_url()
        try:
            response = requests.request(self.method, self.url, data=self.data, timeout = 10)
            return HttpResponse(response)

        except ConnectionError:
            raise ErrorException(f"Failed to establish a connection. Please check your network or URL.")
        except InvalidURL:
            raise ErrorException(f"The URL provided is invalid. Please check the URL format.")
        except TooManyRedirects:
            raise ErrorException(f"Too many redirects. The URL may be redirecting in a loop.")
        except Timeout:
            raise ErrorException(f"The request timed out. The server may be taking too long to respond.")
        except Exception as e:
            raise ErrorException(f"An unexpected error occurred: {e}")
        return HttpResponse()


    
