from urllib.parse import urlparse

def vaccine_parser(url):
    """
    Parses the target URL and extracts its components.

    Args:
        url (str): The target URL to parse.

    Returns:
        dict: A dictionary containing the parsed URL components.
    """

    parsed_url = urlparse(url)
    print("Scheme:", parsed_url.scheme)
    print("Netloc:", parsed_url.netloc)
    print("Path:", parsed_url.path)
    print("Params:", parsed_url.params)
    print("Query:", parsed_url.query)
    print("Fragment:", parsed_url.fragment)
    
    return {
        "scheme": parsed_url.scheme,
        "netloc": parsed_url.netloc,
        "path": parsed_url.path,
        "params": parsed_url.params,
        "query": parsed_url.query,
        "fragment": parsed_url.fragment
    }