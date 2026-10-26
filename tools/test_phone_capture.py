import json
import unittest

from mitmproxy import http
from mitmproxy.test import tflow

from phone_capture import PhoneCapture
from test_quarantine import QuarantineTest


class PhoneCaptureTest(unittest.TestCase):
    def setUp(self):
        QuarantineTest.setUp(self)
        self.addon = PhoneCapture()

    def make_flow(self, method="GET", path="/firmware/check"):
        flow = tflow.tflow()
        flow.request = http.Request.make(method, "https://mobile-app.awair.is" + path)
        return flow

    def test_write_command_never_sent_upstream(self):
        flow = self.make_flow("POST", "/event/ota-upgrade")
        self.addon.requestheaders(flow)
        self.assertEqual(flow.response.status_code, 403)

    def test_get_command_also_blocked(self):
        flow = self.make_flow("GET", "/event/ota-upgrade")
        self.addon.requestheaders(flow)
        self.assertEqual(flow.response.status_code, 403)

    def test_registration_body_is_captured_but_registration_is_blocked(self):
        flow = self.make_flow("POST")
        flow.request = http.Request.make("POST", "https://internal.awair.is/v1.2/users/123/register-device")
        self.addon.requestheaders(flow)
        self.assertFalse(flow.request.stream)
        self.assertIsNone(flow.response)
        body = b'{"deviceType":"awair-element","deviceId":424242,"secureCode":"TEST_ONLY"}'
        flow.request.content = body
        self.addon.request(flow)
        self.assertEqual(flow.response.status_code, 403)
        self.addon.response(flow)
        row = json.loads((self.root / "responses.jsonl").read_text())
        self.assertTrue(row["locally_blocked"])
        self.assertEqual((self.root / row["request_body"]["file"]).read_bytes(), body)

    def test_metadata_read_is_archived_and_returned(self):
        flow = self.make_flow()
        self.addon.requestheaders(flow)
        self.assertIsNone(flow.response)
        flow.response = http.Response.make(200, b'{"version":"1.6.1"}', {"Content-Type": "application/json"})
        self.addon.response(flow)
        self.assertEqual(flow.response.status_code, 200)
        self.assertTrue((self.root / "responses.jsonl").exists())

    def test_onboarding_diagnostics_are_buffered_and_locally_blocked(self):
        flow = self.make_flow("POST")
        flow.request = http.Request.make("POST", "https://b2c-mobile-app.awair.is/v1alpha1/users/self:logOnboardingEvents")
        self.addon.requestheaders(flow)
        self.assertFalse(flow.request.stream)
        body = b'{"events":[{"ble_response":"TEST_ONLY"}]}'
        flow.request.content = body
        self.addon.request(flow)
        self.assertEqual(flow.response.status_code, 403)
        self.addon.response(flow)
        row = json.loads((self.root / "responses.jsonl").read_text())
        self.assertTrue(row["locally_blocked"])
        self.assertEqual((self.root / row["request_body"]["file"]).read_bytes(), body)

    def test_firmware_body_is_archived_and_withheld(self):
        flow = self.make_flow(path="/firmware/1.6.1.bin")
        flow.response = http.Response.make(200, b"firmware", {"Content-Type": "application/octet-stream"})
        self.addon.response(flow)
        self.assertEqual(flow.response.status_code, 503)
        self.assertNotIn(b"firmware", flow.response.raw_content)


if __name__ == "__main__":
    unittest.main()
