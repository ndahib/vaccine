from vaccine.config import TERMINAL_COLORS as COLOR, HEADER
from vaccine.cli.parser import parse_arguments
from vaccine.cli.commands import vaccine_scanner

def main() -> None:
    """
    Main entry point for the vaccine scanner.
    Parses command-line arguments and initiates the scanning process.
    """

    print(f"{ COLOR['INFO'] + HEADER + COLOR['RESET'] }")
    args = parse_arguments()
    vaccine_scanner(args.url, args.output, args.request_method)



if __name__ == "__main__":
    main()
