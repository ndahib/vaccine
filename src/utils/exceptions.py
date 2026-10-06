
class ErrorException(Exception):
    error_message ="An unexpected error occurred"

    def __init__(self, message=error_message):
        super().__init__(message)
