
import tomllib
from pathlib import Path
from urllib.parse import parse_qsl

from vaccine.config.context import ScanContext
from vaccine.utils.exceptions import ErrorException


def read_config(config_path: str | None) -> dict:
    if config_path is None:
        return {}

    path = Path(config_path)

    if not path.is_file():
        raise ErrorException(f"Config file not found: {path}")

    try:
        with path.open("rb") as file:
            return tomllib.load(file)
    except tomllib.TOMLDecodeError as exc:
        raise ErrorException(f"Invalid TOML config: {path}") from exc


def load_scan_context(
    config_path: str | None = None,
    cli_options: dict | None = None,
) -> ScanContext:
    config = read_config(config_path).get("request", {})
    cli = cli_options or {}

    defaults = ScanContext()

    def setting(name):
        if cli.get(name) is not None:
            return cli[name]
        if config.get(name) is not None:
            return config[name]
        return getattr(defaults, name)

    raw_method = setting("method")
    method = str(raw_method).upper() if raw_method else "GET"

    headers = {
        **config.get("headers", {}),
        **(cli.get("headers") or {}),
    }

    cookies = {
        **config.get("cookies", {}),
        **(cli.get("cookies") or {}),
    }

    if cli.get("data") is not None:
        data = cli["data"]
    elif config.get("data") is not None:
        if not isinstance(config["data"], str):
            raise ErrorException(
                "Config request.data must be a URL-encoded string."
            )
        data = parse_qsl(
            config["data"],
            keep_blank_values=True,
        )
    else:
        data = defaults.data

    if method not in {"GET", "POST"}:
        raise ErrorException("HTTP method must be GET or POST.")

    if method == "POST" and data is None:
        raise ErrorException(
            "POST requires request data. Provide --data or request.data in the config."
        )

    if method == "GET" and data is not None:
        raise ErrorException(
            "Request data is only supported with POST."
        )

    return ScanContext(
        method=method,
        timeout=setting("timeout"),
        follow_redirects=setting("follow_redirects"),
        headers=headers,
        cookies=cookies,
        data=data,
    )
