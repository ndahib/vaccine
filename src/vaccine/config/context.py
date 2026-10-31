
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
    data: list[tuple[str, str]] | None = None

    def get_sender(self) -> Callable:
        def sender(parsed_url: dict, method: str | None = None, data: list[tuple[str, str]] | None = None):
            current_method = (method or self.method).upper()
            actual_data = data if data is not None else (self.data if current_method == "POST" else None)
            request = HttpRequest(
                parsed_url,
                method=current_method,
                data=actual_data,
                headers=self.headers,
                cookies=self.cookies,
                timeout=self.timeout,
                allow_redirects=self.follow_redirects,
            )
            return request.send_request()

        return sender

