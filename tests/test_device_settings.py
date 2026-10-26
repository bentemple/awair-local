import io
import json
import unittest
import urllib.error
from unittest.mock import patch

from server import device_settings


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
        if self.error:
            raise self.error
        return self.response


class DeviceSettingsTests(unittest.TestCase):
    def _read_with(self, payload, peer="192.0.2.25", timeout=1.5):
        opener = _Opener(response=_Response(json.dumps(payload).encode()))
        with patch.object(device_settings.urllib.request, "build_opener", return_value=opener) as build:
            result = device_settings.read_device_settings(peer, timeout)
        return result, opener, build

    def test_normalizes_only_known_command_fields_and_reported_version(self):
        result, opener, build = self._read_with({
            "fw_version": "1.4.1",
            "display": {
                "mode": "clock", "temp_unit": "f", "clock_mode": "24hr",
                "default_mode": "on", "unknown": "ignored", "text": "invalid",
            },
            "led": {"mode": "manual", "brightness": "75", "ignored": True},
            "timezone": "America/Chicago",
            "preference": "sleep",
            "score_formula": "linear",
            "connection_monitor": {"enable": True},
            "sensor_server": {"enable": True},
            "firmware_hash": "should-not-be-inferred",
        })

        self.assertEqual(result, {
            "settings": {
                "display": {
                    "mode": "clock", "temp_unit": "f", "clock_mode": "24hr",
                    "default_mode": "on",
                },
                "led": {"mode": "manual", "brightness": 29},
                "timezone": {"timezone": "America/Chicago"},
            },
            "firmware_version": "1.4.1",
        })
        request, used_timeout = opener.calls[0]
        self.assertEqual(request.full_url, "http://192.0.2.25:80/settings/config/data")
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(used_timeout, 1.5)
        handlers = build.call_args.args
        self.assertEqual(len(handlers), 2)
        self.assertIsInstance(handlers[0], device_settings.urllib.request.ProxyHandler)
        self.assertEqual(handlers[0].proxies, {})
        self.assertIsInstance(handlers[1], device_settings._NoRedirect)

    def test_supports_ipv6_and_caps_timeout(self):
        result, opener, _ = self._read_with({"fw_version": "1.4.1"}, "2001:db8::5", timeout=30)
        self.assertEqual(result["firmware_version"], "1.4.1")
        request, used_timeout = opener.calls[0]
        self.assertEqual(request.full_url, "http://[2001:db8::5]:80/settings/config/data")
        self.assertEqual(used_timeout, device_settings._MAX_TIMEOUT)

    def test_extracts_hash_only_from_explicit_reported_local_build_label(self):
        result, _, _ = self._read_with({"fw_version": "1.4.1+local.A1B2C3D4"})
        self.assertEqual(result, {
            "settings": {}, "firmware_version": "1.4.1", "firmware_hash": "a1b2c3d4",
        })

    def test_normalizes_device_display_string_only_for_known_modes(self):
        result, _, _ = self._read_with({"display": "clock"})
        self.assertEqual(result, {"settings": {"display": {"mode": "clock"}}})

        result, _, _ = self._read_with({"display": '{"mode":"clock"}'})
        self.assertEqual(result, {"settings": {}})

    def test_converts_reported_raw_led_brightness_to_command_percentage(self):
        for raw, expected in ((0, 0), (127, 50), (255, 100), (256, None)):
            with self.subTest(raw=raw):
                result, _, _ = self._read_with({"led": {"mode": "sleep", "brightness": raw}})
                expected_settings = {"led": {"mode": "sleep"}}
                if expected is not None:
                    expected_settings["led"]["brightness"] = expected
                self.assertEqual(result, {"settings": expected_settings})

    def test_rejects_non_ip_without_network_request(self):
        with patch.object(device_settings.urllib.request, "build_opener") as build:
            result = device_settings.read_device_settings("device.example.test")
        self.assertEqual(result, {"settings": {}, "error": "peer address must be an IP address"})
        build.assert_not_called()

    def test_rejects_bad_timeout(self):
        with patch.object(device_settings.urllib.request, "build_opener") as build:
            result = device_settings.read_device_settings("192.0.2.10", timeout=0)
        self.assertEqual(result, {"settings": {}, "error": "timeout must be a positive number"})
        build.assert_not_called()

    def test_bounds_response_size(self):
        body = b" " * (device_settings._MAX_RESPONSE_BYTES + 1)
        opener = _Opener(response=_Response(body))
        with patch.object(device_settings.urllib.request, "build_opener", return_value=opener):
            result = device_settings.read_device_settings("192.0.2.10")
        self.assertEqual(result, {"settings": {}, "error": "device response is too large"})

    def test_handles_http_network_and_timeout_failures(self):
        errors = (
            (urllib.error.HTTPError("http://192.0.2.10", 503, "unavailable", {}, io.BytesIO()),
             "device returned HTTP 503"),
            (urllib.error.URLError("offline"), "device request failed"),
            (TimeoutError("late"), "device request timed out"),
        )
        for error, expected in errors:
            with self.subTest(expected=expected):
                opener = _Opener(error=error)
                with patch.object(device_settings.urllib.request, "build_opener", return_value=opener):
                    result = device_settings.read_device_settings("192.0.2.10")
                self.assertEqual(result, {"settings": {}, "error": expected})

    def test_ignores_invalid_values_and_non_object_json(self):
        result, _, _ = self._read_with({
            "display": {"mode": "anything", "temp_unit": "F"},
            "led": {"mode": "manual", "brightness": 255},
            "timezone": "Mars/Phobos",
            "fw_version": " 1.4.1",
        })
        self.assertEqual(result, {"settings": {"led": {"mode": "manual", "brightness": 100}}})

        opener = _Opener(response=_Response(b"[]"))
        with patch.object(device_settings.urllib.request, "build_opener", return_value=opener):
            result = device_settings.read_device_settings("192.0.2.10")
        self.assertEqual(result, {"settings": {}, "error": "device response must be a JSON object"})

    def test_malformed_json_reports_location_without_echoing_response(self):
        opener = _Opener(response=_Response(b'{"ssid":"private-name", bad}'))
        with patch.object(device_settings.urllib.request, "build_opener", return_value=opener):
            result = device_settings.read_device_settings("192.0.2.10")
        self.assertEqual(result, {
            "settings": {}, "error": "device returned invalid JSON at line 1, column 25",
        })
        self.assertNotIn("private-name", result["error"])

    def test_normalizes_valid_device_shape_with_display_string(self):
        body = (
            b'{"device_uuid":"id","wifi_mac":"aa","ssid":"home",'
            b'"ip":"192.0.2.90","netmask":"255.255.255.0",'
            b'"gateway":"192.0.2.1","fw_version":"1.6.1",'
            b'"timezone":"America/Chicago","display":"score",'
            b'"led":{"mode":"manual","brightness":0},"voc_feature_set":34}'
        )
        opener = _Opener(response=_Response(body))
        with patch.object(device_settings.urllib.request, "build_opener", return_value=opener):
            result = device_settings.read_device_settings("192.0.2.10")
        self.assertEqual(result, {
            "settings": {
                "display": {"mode": "score"},
                "led": {"mode": "manual", "brightness": 0},
                "timezone": {"timezone": "America/Chicago"},
            },
            "firmware_version": "1.6.1",
        })

    def test_repairs_only_observed_raw_timezone_backslash(self):
        body = (
            b'{"device_uuid":"id","wifi_mac":"aa","ssid":"home",'
            b'"ip":"192.0.2.93","netmask":"255.255.255.0",'
            b'"gateway":"192.0.2.1","fw_version":"1.6.1",'
            b'"timezone":"America\\Chicago","display":"score",'
            b'"led":{"mode":"sleep","brightness":127},"voc_feature_set":34}'
        )
        opener = _Opener(response=_Response(body))
        with patch.object(device_settings.urllib.request, "build_opener", return_value=opener):
            result = device_settings.read_device_settings("192.0.2.10")
        self.assertEqual(result, {
            "settings": {
                "display": {"mode": "score"},
                "led": {"mode": "sleep", "brightness": 50},
                "timezone": {"timezone": "America/Chicago"},
            },
            "firmware_version": "1.6.1",
            "notes": [
                "The device reported a backslash in its time zone. Send the selected time zone to save the correction."
            ],
        })

    def test_truncated_response_is_not_repaired(self):
        body = (
            b'{"device_uuid":"id","timezone":"America/Chicago",'
            b'"display":"score","led":{"mode":"sleep"'
        )
        opener = _Opener(response=_Response(body))
        with patch.object(device_settings.urllib.request, "build_opener", return_value=opener):
            result = device_settings.read_device_settings("192.0.2.94")
        self.assertEqual(result["settings"], {})
        self.assertRegex(result["error"], r"^device returned invalid JSON at line 1, column [0-9]+$")


if __name__ == "__main__":
    unittest.main()
