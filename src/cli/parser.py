from argparse import ArgumentParser, Namespace
from rich_argparse import RichHelpFormatter


def parse_arguments() -> Namespace:
    """
    Parse command-line arguments for the vaccine scanner.

    @return: Namespace object containing parsed arguments.
    """
    parser: ArgumentParser = ArgumentParser(
        description="Vaccine: A SQL Injection Scanner",
        formatter_class=RichHelpFormatter
    )

    parser.add_argument(
        "url",
        type=str,
        help="Target URL to scan for SQL injection vulnerabilities."
    )
    parser.add_argument(
        "-x", "--request-method",
        type=str,
        choices=["GET", "POST"],
        default="GET",
        help="HTTP request method to use (default: GET)."
    )

    parser.add_argument(
        "-o", "--output",
        type=str,
        default="output.txt",
        help="File path to save extracted data (default: output.txt)."
    )
    args = parser.parse_args()
    args.url = args.url.strip()
    return args
