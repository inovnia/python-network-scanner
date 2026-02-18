import unittest

from network_scanner import parse_ports, parse_targets


class TestParsing(unittest.TestCase):
    def test_parse_ports_single_and_range(self):
        self.assertEqual(parse_ports("22,80,8000-8002"), [22, 80, 8000, 8001, 8002])

    def test_parse_ports_reject_invalid(self):
        with self.assertRaises(ValueError):
            parse_ports("70000")

    def test_parse_targets_cidr(self):
        self.assertEqual(parse_targets("192.168.1.0/30"), ["192.168.1.1", "192.168.1.2"])

    def test_parse_targets_range(self):
        self.assertEqual(parse_targets("192.168.1.10-192.168.1.12"), ["192.168.1.10", "192.168.1.11", "192.168.1.12"])


if __name__ == "__main__":
    unittest.main()
