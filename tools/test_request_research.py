import json
from pathlib import Path
import tempfile
import unittest

from build_request_map import observed_map
from probe_ota import candidates, second_round_candidates, third_round_candidates, classify, validate_target


class ResearchSafetyTest(unittest.TestCase):
    def test_reports_exclude_credentials_and_personal_values(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            body = json.dumps({"email": "private@example.test", "firmware": {"version": "1.4.1"}}).encode()
            (root / "body").write_bytes(body)
            record = {"method": "GET", "url": "https://mobile-app.awair.is/v1/users/123/devices/awair-element_456?token=SECRET_QUERY",
                      "request_headers": [["authorization", "Bearer SECRET_TOKEN"]], "status": 200,
                      "decoded_body": {"file": "body", "size": len(body)}}
            manifest = root / "responses.jsonl"
            manifest.write_text(json.dumps(record) + "\n")
            rendered = json.dumps(observed_map(manifest))
            for secret in ("private@example.test", "SECRET_QUERY", "SECRET_TOKEN", "awair-element_456", "/users/123"):
                self.assertNotIn(secret, rendered)
            self.assertIn("Bearer", rendered)
            self.assertIn("deviceUuid", rendered)

    def test_plan_is_get_only_and_restricted_to_firmware_service(self):
        for item in candidates() + second_round_candidates() + third_round_candidates():
            self.assertEqual(item["method"], "GET")
            validate_target(item["url"])
        for forbidden in ("http://ota.awair.is/v1/firmwares", "https://other.example/v1/firmwares",
                          "https://ota.awair.is/v1/devices/x/commands/ota-upgrade",
                          "https://ota.awair.is/v1/%63ommands/x", "https://ota.awair.is/v1/firmware?action=upgrade"):
            with self.assertRaises(ValueError):
                validate_target(forbidden)

    def test_auth_failure_does_not_prove_a_route_exists(self):
        result, _ = classify(403, b'{"message":"API key required"}', "application/json")
        self.assertEqual(result, "authentication_or_gateway_restriction")
        result, _ = classify(404, b'{"code":5,"message":"Method does not exist."}', "application/json")
        self.assertEqual(result, "route_not_registered")


if __name__ == "__main__":
    unittest.main()
