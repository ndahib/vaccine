
from argparse import ArgumentParser, Namespace
from rich_argparse import RichHelpFormatter

def parse_arguments() -> Namespace:
    parser = ArgumentParser(
        description="Vaccine: A SQL Injection Scanner",
        formatter_class=RichHelpFormatter,
    )

    parser.add_argument(
        "url",
        type=str,
        help="Target URL to scan.",
    )

    parser.add_argument(
        "-x", "--request-method",
        type=str.upper,
        choices=["GET", "POST"],
        default=None,
        help="HTTP method. Overrides the config file.",
    )

    parser.add_argument(
        "-o", "--output",
        type=str,
        default="output.txt",
        help="File path for extracted data.",
    )

    parser.add_argument(
        "-p", "--parameter",
        type=str,
        default=None,
        help="Parameter to test. If omitted, use your parameter discovery logic.",
    )

    parser.add_argument(
        "-c", "--cookie",
        type=str,
        default=None,
        help='Cookies, for example: "session=abc; tracking=xyz".',
    )

    parser.add_argument(
        "--config",
        type=str,
        default=None,
        help="Path to an optional TOML config file.",
    )

    
    parser.add_argument(
        "-t", "--technique",
        type=str.lower,
        choices=["boolean", "error"],
        default=None,
        help=(
            "SQL injection technique to use: boolean or error. "
            "If omitted, both techniques are run."
        )
    )
    parser.add_argument(
        "-X", "--method",
        type=str.upper,
        choices=["GET", "POST"],
        default="GET",
        help="HTTP method: GET or POST (default: GET).",
    )

    parser.add_argument(
        "-d", "--data",
        type=str,
        default=None,
        help='POST form data, e.g. "username=test&password=123".',
    )

    args = parser.parse_args()

    if args.method == "POST" and args.data is None:
        parser.error("--method POST requires --data to be specified.")

    if args.method == "GET" and args.data is not None:
        parser.error("--data can only be used with --method POST.")

    args.url = args.url.strip()
    return args
