
from vaccine.common_config import TERMINAL_COLORS as COLOR, HEADER
from vaccine.cli.parser import parse_arguments
from vaccine.cli.commands import vaccine_scanner
from vaccine.config.loader import load_scan_context


def parse_cookie_string(cookie_string: str | None) -> dict[str, str]:
    """Convert 'session=abc; tracking=xyz' into a cookie dictionary."""
    cookies = {}

    if not cookie_string:
        return cookies

    for item in cookie_string.split(";"):
        item = item.strip()
        if "=" not in item:
            raise ValueError(
                "Invalid cookie format. Expected name=value pairs."
            )

        name, value = item.split("=", 1)
        name = name.strip()
        value = value.strip()

        if not name:
            raise ValueError("Cookie names cannot be empty.")

        cookies[name] = value

    return cookies


def main() -> None:
    print(f"{COLOR['INFO']}{HEADER}{COLOR['RESET']}")

    args = parse_arguments()

    cli_options = {
        "method": args.request_method,
        "cookies": parse_cookie_string(args.cookie),
    }

    context = load_scan_context(
        config_path=args.config,
        cli_options=cli_options,
    )
    print("args", args)
    vaccine_scanner(
        args.url,
        args.output,
        context=context,
        parameter=args.parameter,
        technique=args.technique,
    )


if __name__ == "__main__":
    main()
