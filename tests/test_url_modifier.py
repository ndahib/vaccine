import pytest
from vaccine.core.injector import replace_parameter

def test_replace_single_parameter_success():
    """Test that a unique parameter's value is correctly replaced."""
    original_parsed_url = {
        "scheme": "https",
        "host": "example.com",
        "query": [("search", "python"), ("page", "1")]
    }
    
    result = replace_parameter(original_parsed_url, "search", "pytest")
    
    assert result["query"] == [("search", "pytest"), ("page", "1")]


def test_original_dict_is_not_mutated():
    """Verify that the original dictionary remains unchanged (no mutation)."""
    original_parsed_url = {
        "scheme": "https",
        "query": [("id", "123")]
    }
    
    _ = replace_parameter(original_parsed_url, "id", "456")
    assert original_parsed_url["query"] == [("id", "123")]


def test_replace_duplicate_parameters():
    """Test behavior when duplicate parameters exist (replaces all occurrences)."""
    original_parsed_url = {
        "query": [("tag", "coding"), ("user", "alex"), ("tag", "tutorial")]
    }
    
    result = replace_parameter(original_parsed_url, "tag", "python")
    
    assert result["query"] == [("tag", "python"), ("user", "alex"), ("tag", "python")]


def test_non_target_parameters_and_metadata_remain_intact():
    """Ensure non-target keys inside 'query' and other dict metadata are preserved."""
    original_parsed_url = {
        "scheme": "http",
        "port": 8080,
        "query": [("debug", "true"), ("session", "xyz")]
    }
    
    result = replace_parameter(original_parsed_url, "debug", "false")
    
    assert result["scheme"] == "http"
    assert result["port"] == 8080
    assert result["query"] == [("debug", "false"), ("session", "xyz")]


def test_parameter_not_present_raises_key_error():
    """Verify that a KeyError is thrown if the requested parameter is missing."""
    original_parsed_url = {
        "query": [("active", "true")]
    }
    
    with pytest.raises(KeyError) as exc_info:
        replace_parameter(original_parsed_url, "missing_param", "new_val")
        
    assert "missing_param" in str(exc_info.value)
