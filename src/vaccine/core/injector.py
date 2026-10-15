import copy

def replace_parameter(parsed_url: dict, parameter_name: str, new_value: str) -> dict:
    """
    Given a parsed URL dict (from URLParser) and a parameter name,
    return a NEW parsed URL dict where the value of that parameter
    is replaced by new_value.
    - Only the named parameter is touched.
    - Duplicate parameters: only the first occurrence is replaced (or all — your call, document it).
    - The original dict must not be mutated.
    - Non-target parameters keep their original values.
    - If the parameter is not present, raise a clear error (or return None — your call).
    """
    query_list = parsed_url.get("query", [])
    parameter_exists = any(key == parameter_name for key, _ in query_list)
    if not parameter_exists:
        raise KeyError(f"The parameter '{parameter_name}' was not found in the URL query.")
    
    new_parsed_url = dict(parsed_url)
    new_parsed_url["query"] = [
        (k, new_value) if k == parameter_name else (k, v)
        for k, v in parsed_url["query"]
    ]
    
    updated_query = []
    for key, value in new_parsed_url["query"]:
        if key == parameter_name:
            updated_query.append((key, new_value))
        else:
            updated_query.append((key, value))
    new_parsed_url["query"] = updated_query
    
    return new_parsed_url