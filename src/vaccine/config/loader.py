
import tomllib
from pathlib import Path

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

    headers = {
        **config.get("headers", {}),
        **(cli.get("headers") or {}),
    }
    cookies = {
        **config.get("cookies", {}),
        **(cli.get("cookies") or {}),
    }

    return ScanContext(
        method=setting("method"),
        timeout=setting("timeout"),
        follow_redirects=setting("follow_redirects"),
        headers=headers,
        cookies=cookies,
    )
