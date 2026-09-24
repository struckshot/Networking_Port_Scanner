import unittest

from scanner.port_parser import PortParseError, parse_ports


class ValidSpecs(unittest.TestCase):
    def test_single_port(self):
        self.assertEqual(parse_ports("80"), (80,))

    def test_comma_list(self):
        self.assertEqual(parse_ports("22,80,443"), (22, 80, 443))

    def test_range(self):
        self.assertEqual(parse_ports("1-1024"), tuple(range(1, 1025)))

    def test_mixed_range_and_list(self):
        ports = parse_ports("1-1024,3306,8080")
        self.assertEqual(len(ports), 1026)
        self.assertEqual(ports[-2:], (3306, 8080))

    def test_deduplicates_and_sorts(self):
        self.assertEqual(parse_ports("443, 80,80,22-24,23"), (22, 23, 24, 80, 443))

    def test_boundaries(self):
        self.assertEqual(parse_ports("1,65535"), (1, 65535))

    def test_whole_range(self):
        self.assertEqual(len(parse_ports("1-65535")), 65535)

    def test_single_element_range(self):
        self.assertEqual(parse_ports("80-80"), (80,))


class InvalidSpecs(unittest.TestCase):
    def assert_invalid(self, spec):
        with self.assertRaises(PortParseError, msg=repr(spec)):
            parse_ports(spec)

    def test_rejects_bad_input(self):
        for spec in ["", "   ", "abc", "0", "65536", "-5", "80-", "-80", "1-2-3",
                     "22,,80", "22,", ",22", "5-1", "1.5", "80;443", "٣٣", "1 - a"]:  # fmt: skip
            with self.subTest(spec=spec):
                self.assert_invalid(spec)

    def test_none(self):
        self.assert_invalid(None)

    def test_error_is_a_value_error(self):
        self.assertTrue(issubclass(PortParseError, ValueError))

    def test_message_mentions_reversed_range(self):
        with self.assertRaisesRegex(PortParseError, "reversed"):
            parse_ports("100-10")


if __name__ == "__main__":
    unittest.main()
