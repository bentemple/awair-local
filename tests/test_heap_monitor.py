"""Tests for free-heap telemetry: parsing, thresholds, ring buffer, poller fault tolerance."""

import json
import logging
import os
import tempfile
import time
import unittest
import urllib.error
from types import SimpleNamespace
from unittest.mock import patch

import server.admin as admin
from server import config, device_settings, heap_monitor
from server.heap_monitor import HeapMonitor


class _Response:
    status = 200

    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, size=-1):
        return self.body[:size]


class _Opener:
    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.calls = []

    def open(self, request, timeout):
        self.calls.append((request, timeout))
        if self.error is not None:
            raise self.error
        return self.response


class ParseHeapTests(unittest.TestCase):
    def test_returns_present_integer_field(self):
        self.assertEqual(heap_monitor.parse_heap({"timestamp": "t", "heap": 70000}), 70000)
        self.assertEqual(heap_monitor.parse_heap({"heap": 0}), 0)

    def test_accepts_integral_float_and_rejects_fractional(self):
        self.assertEqual(heap_monitor.parse_heap({"heap": 70000.0}), 70000)
        self.assertIsNone(heap_monitor.parse_heap({"heap": 70000.5}))
        self.assertIsNone(heap_monitor.parse_heap({"heap": float("nan")}))
        self.assertIsNone(heap_monitor.parse_heap({"heap": float("inf")}))

    def test_absent_field_is_unknown(self):
        self.assertIsNone(heap_monitor.parse_heap({"timestamp": "t", "score": 50}))

    def test_malformed_values_are_unknown(self):
        for value in ("70000", True, False, None, [70000], {"heap": 1}, -1,
                      heap_monitor.MAX_HEAP_BYTES + 1):
            self.assertIsNone(heap_monitor.parse_heap({"heap": value}), msg=repr(value))

    def test_non_object_payload_is_unknown(self):
        for payload in (None, [], "heap", 5):
            self.assertIsNone(heap_monitor.parse_heap(payload))


class ClassifyHeapTests(unittest.TestCase):
    def test_default_thresholds(self):
        self.assertEqual(heap_monitor.classify_heap(60 * 1024 + 1), "ok")
        self.assertEqual(heap_monitor.classify_heap(60 * 1024), "warn")
        self.assertEqual(heap_monitor.classify_heap(30 * 1024), "warn")
        self.assertEqual(heap_monitor.classify_heap(30 * 1024 - 1), "low")
        self.assertEqual(heap_monitor.classify_heap(0), "low")

    def test_custom_thresholds(self):
        self.assertEqual(heap_monitor.classify_heap(90 * 1024, green_kb=100, yellow_kb=50), "warn")
        self.assertEqual(heap_monitor.classify_heap(101 * 1024, green_kb=100, yellow_kb=50), "ok")
        self.assertEqual(heap_monitor.classify_heap(49 * 1024, green_kb=100, yellow_kb=50), "low")

    def test_unknown_stays_unknown(self):
        self.assertIsNone(heap_monitor.classify_heap(None))


class ReadDeviceHeapTests(unittest.TestCase):
    def _read_with(self, body, peer="192.0.2.7", timeout=1.5):
        opener = _Opener(response=_Response(body))
        with patch.object(device_settings.urllib.request, "build_opener", return_value=opener) as build:
            result = heap_monitor.read_device_heap(peer, timeout=timeout)
        return result, opener, build

    def test_reads_heap_from_air_data_latest(self):
        result, opener, _ = self._read_with(json.dumps({"timestamp": "t", "heap": 70000}).encode())
        self.assertEqual(result, 70000)
        request, used_timeout = opener.calls[0]
        self.assertEqual(request.full_url, "http://192.0.2.7:80/air-data/latest")
        self.assertEqual(used_timeout, 1.5)

    def test_caps_timeout_and_supports_ipv6(self):
        result, opener, _ = self._read_with(b'{"heap": 1}', "2001:db8::5", timeout=30)
        self.assertEqual(result, 1)
        request, used_timeout = opener.calls[0]
        self.assertEqual(request.full_url, "http://[2001:db8::5]:80/air-data/latest")
        self.assertEqual(used_timeout, device_settings._MAX_TIMEOUT)

    def test_missing_field_is_unknown(self):
        result, _, _ = self._read_with(b'{"timestamp": "t", "score": 50}')
        self.assertIsNone(result)

    def test_malformed_json_is_unknown(self):
        result, _, _ = self._read_with(b"{not json")
        self.assertIsNone(result)

    def test_non_object_json_is_unknown(self):
        result, _, _ = self._read_with(b"[1, 2, 3]")
        self.assertIsNone(result)

    def test_connection_errors_are_unknown_without_raising(self):
        errors = (
            urllib.error.URLError("connection refused"),
            TimeoutError("timed out"),
            urllib.error.HTTPError("http://x", 500, "boom", None, None),
            OSError("network down"),
        )
        for error in errors:
            opener = _Opener(error=error)
            with patch.object(device_settings.urllib.request, "build_opener", return_value=opener):
                self.assertIsNone(heap_monitor.read_device_heap("192.0.2.7"))

    def test_invalid_peer_or_timeout_makes_no_request(self):
        for peer in ("not-an-ip", "", None, "192.0.2.7%eth0"):
            with patch.object(device_settings.urllib.request, "build_opener") as build:
                self.assertIsNone(heap_monitor.read_device_heap(peer))
            build.assert_not_called()
        for timeout in (0, -1, "fast", None, float("nan")):
            with patch.object(device_settings.urllib.request, "build_opener") as build:
                self.assertIsNone(heap_monitor.read_device_heap("192.0.2.7", timeout=timeout))
            build.assert_not_called()


class TrendTests(unittest.TestCase):
    def test_delta_over_last_hour(self):
        now = time.time()
        samples = [[now - 3600, 50000], [now - 1800, None], [now, 60000]]
        self.assertEqual(heap_monitor.heap_trend(samples, now), 10000)

    def test_needs_two_good_samples_in_window(self):
        now = time.time()
        self.assertIsNone(heap_monitor.heap_trend([[now, 60000]], now))
        self.assertIsNone(heap_monitor.heap_trend([[now - 7200, 40000], [now, 60000]], now))
        self.assertIsNone(heap_monitor.heap_trend([[now - 100, None], [now, 60000]], now))
        self.assertIsNone(heap_monitor.heap_trend([], now))


class RingBufferTests(unittest.TestCase):
    def test_max_samples_covers_24_hours(self):
        self.assertEqual(heap_monitor.max_samples(60), 24 * 3600 // 60 + 1)
        self.assertEqual(heap_monitor.max_samples(3600), 25)

    def test_trim_drops_old_and_excess_samples(self):
        now = time.time()
        interval = 60
        samples = [[now - i * interval, i] for i in range(2000, 0, -1)]
        trimmed = heap_monitor.trim_samples(samples, now, interval)
        self.assertEqual(len(trimmed), 1440)
        self.assertTrue(all(s[0] >= now - heap_monitor.HISTORY_SECONDS for s in trimmed))
        self.assertEqual(trimmed[-1][1], 1)


class HeapStateFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.makedirs(os.path.join(self.tmp.name, "state"))
        self.path = os.path.join(self.tmp.name, "state", "heap.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_round_trip(self):
        state = {"424242": [[1000.0, 70000], [1060.0, None]]}
        heap_monitor.write_heap_state(self.path, state)
        self.assertEqual(heap_monitor.read_heap_state(self.path), state)

    def test_missing_or_corrupt_file_is_empty(self):
        self.assertEqual(heap_monitor.read_heap_state(self.path), {})
        with open(self.path, "w") as f:
            f.write("not json")
        self.assertEqual(heap_monitor.read_heap_state(self.path), {})
        with open(self.path, "w") as f:
            json.dump([1, 2], f)
        self.assertEqual(heap_monitor.read_heap_state(self.path), {})

    def test_invalid_entries_are_dropped(self):
        with open(self.path, "w") as f:
            json.dump({"not-a-device": [[1, 2]], "424242": [[1, 2], "x", [1, "y"], [1, 2, 3]]}, f)
        self.assertEqual(heap_monitor.read_heap_state(self.path), {"424242": [[1.0, 2]]})


class _FakeRegistry:
    def __init__(self, status=None):
        self._status = status or {}

    def status(self):
        return self._status


class PollerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = os.path.join(self.tmp.name, "state")
        os.makedirs(self.state)
        self.cfg = SimpleNamespace(AWAIR_STATE_PATH=self.state, AWAIR_HEAP_POLL_INTERVAL=60)
        self.path = os.path.join(self.state, "heap.json")

    def tearDown(self):
        self.tmp.cleanup()

    def write_devices(self, obj):
        with open(os.path.join(self.state, "devices.json"), "w") as f:
            json.dump(obj, f)

    def test_targets_prefer_live_mqtt_peer_then_last_ip(self):
        self.write_devices({"424242": {"last_ip": "192.0.2.7"}, "24000": {"last_ip": "192.0.2.8"},
                            "31000": {}})
        registry = _FakeRegistry({"424242": {"peer": ("192.0.2.9", 40001)},
                                  "40000": {"peer": ("192.0.2.10", 40002)}})
        monitor = HeapMonitor(self.cfg, logging.getLogger("test"), registry=registry)
        self.assertEqual(monitor.device_targets(),
                         {"424242": "192.0.2.9", "24000": "192.0.2.8", "40000": "192.0.2.10"})

    def test_poll_records_samples_for_every_known_device(self):
        self.write_devices({"424242": {"last_ip": "192.0.2.7"}})
        seen = []

        def fake_read(ip):
            seen.append(ip)
            return 70000

        monitor = HeapMonitor(self.cfg, logging.getLogger("test"), registry=_FakeRegistry())
        with patch.object(heap_monitor, "read_device_heap", side_effect=fake_read):
            state = monitor.poll_once(now=1000.0)
        self.assertEqual(seen, ["192.0.2.7"])
        self.assertEqual(state, {"424242": [[1000.0, 70000]]})
        with open(self.path) as f:
            self.assertEqual(json.load(f), {"424242": [[1000.0, 70000]]})

    def test_unreachable_device_records_unknown_without_raising(self):
        self.write_devices({"424242": {"last_ip": "192.0.2.7"}, "24000": {"last_ip": "192.0.2.8"}})

        def fake_read(ip):
            if ip == "192.0.2.8":
                raise ConnectionError("device vanished")
            return 65000

        monitor = HeapMonitor(self.cfg, logging.getLogger("test"), registry=_FakeRegistry())
        with patch.object(heap_monitor, "read_device_heap", side_effect=fake_read):
            state = monitor.poll_once(now=2000.0)
        self.assertEqual(state, {"424242": [[2000.0, 65000]], "24000": [[2000.0, None]]})

    def test_poll_merges_history_and_trims_ring(self):
        now = time.time()
        interval = 60
        history = [[now - i * interval, 50000] for i in range(3000, 0, -1)]
        heap_monitor.write_heap_state(self.path, {"424242": history})
        self.write_devices({"424242": {"last_ip": "192.0.2.7"}})
        monitor = HeapMonitor(self.cfg, logging.getLogger("test"), registry=_FakeRegistry())
        with patch.object(heap_monitor, "read_device_heap", return_value=50000):
            state = monitor.poll_once(now=now)
        self.assertEqual(len(state["424242"]), heap_monitor.max_samples(interval))
        self.assertTrue(all(s[0] >= now - heap_monitor.HISTORY_SECONDS for s in state["424242"]))

    def test_run_survives_poll_faults_and_stops(self):
        monitor = HeapMonitor(self.cfg, logging.getLogger("test"), registry=_FakeRegistry(),
                              interval=0.01)
        calls = []

        def exploding_poll():
            calls.append(1)
            monitor.stop()
            raise RuntimeError("disk on fire")

        with patch.object(monitor, "poll_once", side_effect=exploding_poll):
            monitor.run()
        self.assertEqual(calls, [1])

    def test_run_returns_immediately_when_stopped(self):
        monitor = HeapMonitor(self.cfg, logging.getLogger("test"), registry=_FakeRegistry(),
                              interval=0.01)
        monitor.stop()
        with patch.object(monitor, "poll_once") as poll:
            monitor.run()
        poll.assert_not_called()


class DashboardCellTests(unittest.TestCase):
    cfg = SimpleNamespace()

    def test_green_yellow_red_cells(self):
        now = time.time()
        green = admin._heap_cell([[now, 70000]], self.cfg, now)
        self.assertIn("heap-ok", green)
        self.assertIn("68 KB", green)
        self.assertIn("heap-warn", admin._heap_cell([[now, 40000]], self.cfg, now))
        self.assertIn("heap-low", admin._heap_cell([[now, 20000]], self.cfg, now))

    def test_trend_indicator(self):
        now = time.time()
        up = admin._heap_cell([[now - 3600, 50000], [now, 70000]], self.cfg, now)
        self.assertIn("+19.5 KB/h", up)
        down = admin._heap_cell([[now - 3600, 70000], [now, 50000]], self.cfg, now)
        self.assertIn("\u221219.5 KB/h", down)

    def test_unknown_is_gray_na(self):
        now = time.time()
        self.assertIn("n/a", admin._heap_cell([], self.cfg, now))
        self.assertIn("n/a", admin._heap_cell([[now, None]], self.cfg, now))

    def test_dashboard_lists_free_heap_column(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        state_dir = os.path.join(tmp.name, "state")
        os.makedirs(state_dir)
        cfg = SimpleNamespace(AWAIR_STATE_PATH=state_dir, AWAIR_IMAGE_PATH=os.path.join(tmp.name, "i.bin"),
                              AWAIR_MQTT_MODE="bundled", AWAIR_SERVER_IP="192.0.2.1",
                              AWAIR_TLS_PORT=8443, AWAIR_MQTT_PORT=1883, AWAIR_ADMIN_PORT="8081")
        now = time.time()
        with open(os.path.join(state_dir, "devices.json"), "w") as f:
            json.dump({"424242": {"last_ip": "192.0.2.7"}}, f)
        heap_monitor.write_heap_state(os.path.join(state_dir, "heap.json"),
                                      {"424242": [[now - 3500, 50000], [now, 70000]]})
        handler_class = admin._make_handler(cfg, "test-key", logging.getLogger("test"))
        handler = object.__new__(handler_class)
        page = handler._dashboard()
        self.assertIn("<th>free heap</th>", page)
        self.assertIn("heap-ok", page)
        self.assertIn("+19.5 KB/h", page)


class HeapConfigTests(unittest.TestCase):
    base = {"AWAIR_SERVER_IP": "192.0.2.50"}

    def test_defaults(self):
        cfg = config.load_config(dict(self.base))
        self.assertEqual(cfg.AWAIR_HEAP_POLL_INTERVAL, 60)
        self.assertEqual(cfg.AWAIR_HEAP_GREEN_KB, 60)
        self.assertEqual(cfg.AWAIR_HEAP_YELLOW_KB, 30)

    def test_custom_values_and_off(self):
        cfg = config.load_config(dict(self.base, AWAIR_HEAP_POLL_INTERVAL="off",
                                      AWAIR_HEAP_GREEN_KB="100", AWAIR_HEAP_YELLOW_KB="50"))
        self.assertIsNone(cfg.AWAIR_HEAP_POLL_INTERVAL)
        self.assertEqual((cfg.AWAIR_HEAP_GREEN_KB, cfg.AWAIR_HEAP_YELLOW_KB), (100, 50))

    def test_invalid_values_rejected(self):
        from server import config
        for env in ({"AWAIR_HEAP_POLL_INTERVAL": "soon"}, {"AWAIR_HEAP_POLL_INTERVAL": "0"},
                    {"AWAIR_HEAP_GREEN_KB": "-5"}, {"AWAIR_HEAP_YELLOW_KB": "many"},
                    {"AWAIR_HEAP_GREEN_KB": "10", "AWAIR_HEAP_YELLOW_KB": "20"}):
            with self.assertRaises(ValueError):
                config.load_config(dict(self.base, **env))


if __name__ == "__main__":
    unittest.main()
