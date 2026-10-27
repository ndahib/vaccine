
from dataclasses import dataclass, field
from typing import Any, Callable
from vaccine.core.http_client import HttpRequest


@dataclass
class ScanContext:
    method: str = "GET"
    timeout: int = 10
    follow_redirects: bool = True
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)

    def get_sender(self) -> Callable:
        def sender(parsed_url: dict, method: str | None = None):
            request = HttpRequest(
                parsed_url,
                method or self.method,
                headers=self.headers,
                cookies=self.cookies,
                timeout=self.timeout,
                allow_redirects=self.follow_redirects,
            )
            return request.send_request()

        return sender
