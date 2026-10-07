import pytest
from unittest.mock import patch, Mock
from requests.exceptions import Timeout, ConnectionError, InvalidURL, TooManyRedirects

from vaccine.core.http_client import HttpRequest, HttpResponse
from vaccine.utils.exceptions import ErrorException


# ---------------------------------------------------------
# Helpers
# ---------------------------------------------------------

def make_url_components(
    scheme="http",
    hostname="example.com",
    port=None,
    path="/",
    params="",
    query=None,
    fragment=""
):
    return {
        "scheme": scheme,
        "hostname": hostname,
        "port": port,
        "path": path,
        "params": params,
        "query": query or [],
        "fragment": fragment,
    }


# ---------------------------------------------------------
# 1. URL building
# ---------------------------------------------------------

@pytest.mark.parametrize(
    "original, components",
    [
        (
            "http://example.com/",
            make_url_components(
                scheme="http",
                hostname="example.com",
                path="/",
            ),
        ),
        (
            "https://example.com:8080/api/users?id=42&cat=books",
            make_url_components(
                scheme="https",
                hostname="example.com",
                port=8080,
                path="/api/users",
                query=[
                    ("id", "42"),
                    ("cat", "books"),
                ],
            ),
        ),
        (
            "http://example.com/search?q=hello+world",
            make_url_components(
                scheme="http",
                hostname="example.com",
                path="/search",
                query=[
                    ("q", "hello world"),
                ],
            ),
        ),
        (
            "https://example.com/filter?debug#results",
            make_url_components(
                scheme="https",
                hostname="example.com",
                path="/filter",
                query=[
                    ("debug", None),
                ],
                fragment="results",
            ),
        ),
        (
            "https://example.com/api?id=42&id=43",
            make_url_components(
                scheme="https",
                hostname="example.com",
                path="/api",
                query=[
                    ("id", "42"),
                    ("id", "43"),
                ],
            ),
        ),
    ],
)
def test_build_url_roundtrip(original, components):
    request = HttpRequest(components)

    assert request._HttpRequest__build_url() == original


# ---------------------------------------------------------
# 2. Unsupported HTTP method
# ---------------------------------------------------------

def test_unsupported_method_raises():
    components = make_url_components()

    request = HttpRequest(
        components,
        method="DELETE",
    )

    with pytest.raises(ValueError):
        request.send_request()


# ---------------------------------------------------------
# 3. POST without body
# ---------------------------------------------------------

def test_post_without_body_raises():
    components = make_url_components()

    request = HttpRequest(
        components,
        method="POST",
        data=None,
    )

    with pytest.raises(ErrorException):
        request.send_request()


# ---------------------------------------------------------
# 4. Lowercase method is normalized
# ---------------------------------------------------------

@patch("vaccine.core.http_client.requests.request")
def test_lowercase_method_is_normalized(mock_request):
    components = make_url_components()

    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.content = b"OK"
    mock_response.headers = {}
    mock_response.elapsed.total_seconds.return_value = 0.1

    mock_request.return_value = mock_response

    request = HttpRequest(
        components,
        method="get",
    )

    request.send_request()

    mock_request.assert_called_once()

    assert mock_request.call_args.args[0] == "GET"


# ---------------------------------------------------------
# 5. Bad hostname
# ---------------------------------------------------------

@patch("vaccine.core.http_client.requests.request")
def test_bad_hostname_raises(mock_request):
    mock_request.side_effect = ConnectionError()

    components = make_url_components(
        hostname="does-not-exist-xyz.example",
        path="/",
    )

    request = HttpRequest(components)

    with pytest.raises(ErrorException):
        request.send_request()


# ---------------------------------------------------------
# 6. Timeout
# ---------------------------------------------------------

@patch("vaccine.core.http_client.requests.request")
def test_timeout_raises(mock_request):
    mock_request.side_effect = Timeout()

    components = make_url_components()

    request = HttpRequest(components)

    with pytest.raises(ErrorException):
        request.send_request()


# ---------------------------------------------------------
# 7. ErrorException string representation
# ---------------------------------------------------------

def test_error_exception_str():
    error = ErrorException("foo")

    assert str(error) == "foo"

