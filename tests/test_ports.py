"""Open-port check of own devices: the port table, one probe on a fake socket, ordering of the
result, the guard against foreign addresses. No real connection is opened.
python -m unittest discover -s tests"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from backend import lan, ports  # noqa: E402

ME = "192.168.50.20"
TV, CAM = "192.168.50.30", "192.168.50.31"


class TableTest(unittest.TestCase):
    def test_every_port_has_a_service_a_known_level_and_a_note(self):
        for port, (service, level, note) in ports.PORTS.items():
            self.assertTrue(0 < port < 65536, port)
            self.assertTrue(service and note, port)
            self.assertIn(level, ports.LEVEL_ORDER, port)

    def test_the_dangerous_ones_are_marked_high(self):
        for port in (21, 23, 3389, 5555, 5900, 7681):
            self.assertEqual(ports.PORTS[port][1], "high", port)

    def test_it_is_a_light_check_not_a_sweep(self):
        self.assertLess(len(ports.PORTS), 50)


class ProbeTest(unittest.TestCase):
    def probe(self, **kw):
        s = mock.Mock()
        s.connect_ex.configure_mock(**kw)
        with mock.patch.object(ports.socket, "socket", return_value=s):
            res = ports._probe(TV, 5555, 0.6)
        self.sock = s
        return res

    def test_open_port(self):
        self.assertEqual(self.probe(return_value=0), 5555)
        self.sock.settimeout.assert_called_once_with(0.6)
        self.sock.connect_ex.assert_called_once_with((TV, 5555))
        self.sock.close.assert_called_once()

    def test_closed_port(self):
        self.assertIsNone(self.probe(return_value=10061))
        self.sock.close.assert_called_once()

    def test_socket_error_is_a_closed_port(self):
        self.assertIsNone(self.probe(side_effect=OSError("unreachable")))
        self.sock.close.assert_called_once()

    def test_nothing_is_sent_or_read(self):
        self.probe(return_value=0)
        self.sock.send.assert_not_called()
        self.sock.sendall.assert_not_called()
        self.sock.recv.assert_not_called()


class CheckTest(unittest.TestCase):
    def check(self, open_ports, ip=TV):
        with mock.patch.object(lan, "_local_ip", return_value=ME), \
                mock.patch.object(ports, "_probe", side_effect=lambda i, p, t: p if p in open_ports else None) as probe:
            try:
                return ports.check(ip)
            finally:
                self.probed = [c.args for c in probe.call_args_list]

    def test_nothing_open(self):
        self.assertEqual(self.check(set()), [])

    def test_every_listed_port_is_tried_on_that_device_only(self):
        self.check(set())
        self.assertEqual(sorted(p for _i, p, _t in self.probed), sorted(ports.PORTS))
        self.assertEqual({i for i, _p, _t in self.probed}, {TV})

    def test_riskiest_first_then_by_number(self):
        res = self.check({80, 5555, 445, 23, 139, 22})
        self.assertEqual([(r["port"], r["level"]) for r in res],
                         [(23, "high"), (5555, "high"), (139, "medium"), (445, "medium"), (22, "info"), (80, "info")])

    def test_result_carries_the_service_and_the_note(self):
        (r,) = self.check({5555})
        self.assertEqual(r, {"port": 5555, "service": "ADB", "level": "high", "note": ports.PORTS[5555][2]})

    def test_foreign_address_is_refused_before_any_probe(self):
        for ip in ("10.99.0.5", "example.com", "192.168.50.255"):
            with self.assertRaises(ValueError):
                self.check({80}, ip=ip)
            self.assertEqual(self.probed, [], ip)


class CheckManyTest(unittest.TestCase):
    def test_foreign_addresses_are_dropped_silently(self):
        with mock.patch.object(lan, "_local_ip", return_value=ME), \
                mock.patch.object(ports, "_probe", side_effect=lambda i, p, t: p if (i, p) in {(TV, 5555), (CAM, 554)} else None) as probe:
            res = ports.check_many([TV, "10.99.0.5", CAM, "not-an-ip"])
        self.assertEqual(list(res), [TV, CAM])
        self.assertEqual([r["service"] for r in res[TV]], ["ADB"])
        self.assertEqual([r["service"] for r in res[CAM]], ["RTSP"])
        self.assertEqual({c.args[0] for c in probe.call_args_list}, {TV, CAM})

    def test_empty_list(self):
        with mock.patch.object(lan, "_local_ip", return_value=ME), mock.patch.object(ports, "_probe") as probe:
            self.assertEqual(ports.check_many([]), {})
            probe.assert_not_called()


if __name__ == "__main__":
    unittest.main()
