
class ErrorException(Exception):
    error_message ="An unexpected error occurred"

    def __init__(self, message=error_message):
        super().__init__(message)


class NormalizationParseError(Exception):
    """Custom exception raised when payload structures fail to parse cleanly."""
    pass