import unittest
from vaccine.core.parser import URLParser


class TestURLParser(unittest.TestCase):

    def parse(self, url):
        parser = URLParser(url)
        return parser.vaccine_parser()

    # ==========================================
    # Basic URL parsing
    # ==========================================

    def test_basic_url(self):
        url = "http://shop.example.com/product?id=42&cat=books"

        result = self.parse(url)

        self.assertEqual(result["scheme"], "http")
        self.assertEqual(result["hostname"], "shop.example.com")
        self.assertEqual(result["port"], None)
        self.assertEqual(result["path"], "/product")
        self.assertEqual(result["params"], "")
        self.assertEqual(result["query"], [
            ("id", "42"),
            ("cat", "books"),
        ])
        self.assertEqual(result["fragment"], "")

    def test_url_with_port_and_fragment(self):
        url = "http://shop.example.com:8080/product/42?id=99#reviews"

        result = self.parse(url)

        self.assertEqual(result["scheme"], "http")
        self.assertEqual(result["hostname"], "shop.example.com")
        self.assertEqual(result["port"], 8080)
        self.assertEqual(result["path"], "/product/42")
        self.assertEqual(result["params"], "")
        self.assertEqual(result["query"], [
            ("id", "99"),
        ])
        self.assertEqual(result["fragment"], "reviews")

    def test_root_url(self):
        url = "http://shop.example.com/"

        result = self.parse(url)

        self.assertEqual(result["scheme"], "http")
        self.assertEqual(result["hostname"], "shop.example.com")
        self.assertEqual(result["port"], None)
        self.assertEqual(result["path"], "/")
        self.assertEqual(result["params"], "")
        self.assertEqual(result["query"], [])
        self.assertEqual(result["fragment"], "")

    # ==========================================
    # Query parameters
    # ==========================================

    def test_duplicate_query_parameters(self):
        url = "http://shop.example.com/product?id=42&id=99"

        result = self.parse(url)

        self.assertEqual(result["query"], [
            ("id", "42"),
            ("id", "99"),
        ])

    def test_parameter_without_equal(self):
        url = "http://shop.example.com/product?debug"

        result = self.parse(url)

        self.assertEqual(result["query"], [
            ("debug", None),
        ])

    def test_empty_parameter_value(self):
        url = "http://shop.example.com/product?debug="

        result = self.parse(url)

        self.assertEqual(result["query"], [
            ("debug", ""),
        ])

    def test_mixed_query_parameters(self):
        url = "http://shop.example.com/product?id=42&debug&cat=books"

        result = self.parse(url)

        self.assertEqual(result["query"], [
            ("id", "42"),
            ("debug", None),
            ("cat", "books"),
        ])

    def test_empty_query_segments_are_ignored(self):
        url = "http://shop.example.com/product?id=42&&cat=books"

        result = self.parse(url)

        self.assertEqual(result["query"], [
            ("id", "42"),
            ("cat", "books"),
        ])

    def test_empty_parameter_key_is_ignored(self):
        url = "http://shop.example.com/product?=value"

        result = self.parse(url)

        self.assertEqual(result["query"], [])

    # ==========================================
    # URL decoding
    # ==========================================

    def test_url_encoded_value(self):
        url = "http://shop.example.com/product?name=O%27Brien"

        result = self.parse(url)

        self.assertEqual(result["query"], [
            ("name", "O'Brien"),
        ])

    def test_url_encoded_key(self):
        url = "http://shop.example.com/product?user%20name=hamza"

        result = self.parse(url)

        self.assertEqual(result["query"], [
            ("user name", "hamza"),
        ])

    def test_plus_is_decoded_as_space(self):
        url = "http://shop.example.com/product?name=John+Doe"

        result = self.parse(url)

        self.assertEqual(result["query"], [
            ("name", "John Doe"),
        ])

    def test_encoded_plus_is_preserved(self):
        url = "http://shop.example.com/product?name=C%2B%2B"

        result = self.parse(url)

        self.assertEqual(result["query"], [
            ("name", "C++"),
        ])

    # ==========================================
    # Query values containing '='
    # ==========================================

    def test_value_can_contain_equal(self):
        url = "http://shop.example.com/product?token=abc=123"

        result = self.parse(url)

        self.assertEqual(result["query"], [
            ("token", "abc=123"),
        ])

    # ==========================================
    # No query
    # ==========================================

    def test_no_query_parameters(self):
        url = "http://shop.example.com/product"

        result = self.parse(url)

        self.assertEqual(result["query"], [])

    # ==========================================
    # Fragment
    # ==========================================

    def test_fragment_is_separate_from_query(self):
        url = "http://shop.example.com/product?id=42#reviews"

        result = self.parse(url)

        self.assertEqual(result["query"], [
            ("id", "42"),
        ])

        self.assertEqual(result["fragment"], "reviews")

    # ==========================================
    # Parser state
    # ==========================================

    def test_parsing_multiple_times_does_not_duplicate_parameters(self):
        url = "http://shop.example.com/product?id=42&id=99"

        parser = URLParser(url)

        first_result = parser.vaccine_parser()
        second_result = parser.vaccine_parser()

        expected = [
            ("id", "42"),
            ("id", "99"),
        ]

        self.assertEqual(first_result["query"], expected)
        self.assertEqual(second_result["query"], expected)


if __name__ == "__main__":
    unittest.main(verbosity=2)
