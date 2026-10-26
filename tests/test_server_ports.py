"""Configuration and image cache behavior for configurable listener ports."""

import base64
import hashlib
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
import patch_firmware
from server import config, image
from server import http_tls


class ConfiguredPortTests(unittest.TestCase):
    def test_default_ports_match_compose_defaults(self):
        cfg = config.load_config({"AWAIR_SERVER_IP": "192.0.2.50"})
        self.assertEqual(cfg.AWAIR_TLS_PORT, 8443)
        self.assertEqual(cfg.AWAIR_MQTT_PORT, 1883)

    def test_explicit_ports_are_parsed(self):
        cfg = config.load_config({
            "AWAIR_SERVER_IP": "192.0.2.50",
            "AWAIR_TLS_PORT": "18443",
            "AWAIR_MQTT_PORT": "11883",
        })
        self.assertEqual(
            (cfg.AWAIR_TLS_PORT, cfg.AWAIR_MQTT_PORT),
            (18443, 11883),
        )

    def test_mqtt_reboot_timeout_defaults_to_300_and_parses_values(self):
        base = {"AWAIR_SERVER_IP": "192.0.2.50"}
        for raw in (None, "", "  "):
            env = dict(base, **({} if raw is None else {"AWAIR_MQTT_REBOOT_TIMEOUT": raw}))
            with self.subTest(raw=raw):
                self.assertEqual(config.load_config(env).AWAIR_MQTT_REBOOT_TIMEOUT, 300)
        for raw in ("off", "OFF", " Off "):
            with self.subTest(raw=raw):
                env = dict(base, AWAIR_MQTT_REBOOT_TIMEOUT=raw)
                self.assertIsNone(config.load_config(env).AWAIR_MQTT_REBOOT_TIMEOUT)
        cfg = config.load_config(dict(base, AWAIR_MQTT_REBOOT_TIMEOUT="3600"))
        self.assertEqual(cfg.AWAIR_MQTT_REBOOT_TIMEOUT, 3600)

    def test_invalid_mqtt_reboot_timeout_is_rejected(self):
        for value in ("0", "-5", "abc", "1.5", "on"):
            with self.subTest(value=value), self.assertRaisesRegex(
                    ValueError, "AWAIR_MQTT_REBOOT_TIMEOUT"):
                config.load_config({"AWAIR_SERVER_IP": "192.0.2.50",
                                    "AWAIR_MQTT_REBOOT_TIMEOUT": value})

    def test_invalid_ports_are_rejected(self):
        for name in ("AWAIR_TLS_PORT", "AWAIR_MQTT_PORT"):
            for value in ("0", "65536", "abc"):
                with self.subTest(name=name, value=value), self.assertRaisesRegex(
                        ValueError, name):
                    config.load_config({"AWAIR_SERVER_IP": "192.0.2.50", name: value})

    def test_legacy_global_arm_does_not_block_public_tls_ota(self):
        image_bytes = b"patched firmware bytes"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            state = root / "state"
            state.mkdir()
            served_image = root / "custom.bin"
            served_image.write_bytes(image_bytes)
            (state / "ota_armed").touch()
            cfg = SimpleNamespace(AWAIR_STATE_PATH=str(state), AWAIR_IMAGE_PATH=str(served_image))
            handler_type = http_tls._make_handler(cfg)

            class InProcessHandler(handler_type):
                def __init__(self, peer_ip):
                    self.path = "/firmwares/default"
                    self.client_address = (peer_ip, 12345)
                    self.response = None

                def _send(self, status, body=b"", headers=()):
                    self.response = (status, body, dict(headers))

            handler = object.__new__(InProcessHandler)
            handler.__init__("127.0.0.1")
            handler_type.do_GET(handler)
            self.assertEqual(handler.response[0], 200)
            self.assertEqual(handler.response[1], image_bytes)

    def test_tls_handler_serves_repeatably_without_a_permit(self):
        image_bytes = b"patched firmware bytes"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            state = root / "state"
            state.mkdir()
            served_image = root / "custom.bin"
            served_image.write_bytes(image_bytes)
            cfg = SimpleNamespace(AWAIR_STATE_PATH=str(state), AWAIR_IMAGE_PATH=str(served_image))
            handler_type = http_tls._make_handler(cfg)

            class InProcessHandler(handler_type):
                def __init__(self, peer_ip):
                    self.path = "/firmwares/default"
                    self.client_address = (peer_ip, 12345)
                    self.response = None

                def _send(self, status, body=b"", headers=()):
                    self.response = (status, body, dict(headers))

            def request(peer_ip):
                handler = object.__new__(InProcessHandler)
                handler.__init__(peer_ip)
                handler_type.do_GET(handler)
                return handler.response

            for peer_ip in ("127.0.0.2", "127.0.0.1", "127.0.0.1"):
                response = request(peer_ip)
                self.assertEqual(response[0], 200)
                self.assertEqual(response[1], image_bytes)
                self.assertEqual(response[2]["Content-MD5"],
                                 base64.b64encode(hashlib.md5(image_bytes).digest()).decode())

    def test_port_changes_regenerate_cached_image(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            stock = root / "stock.elf"
            stock.write_bytes(b"verified fixture")
            cfg = SimpleNamespace(
                AWAIR_SERVER_IP="192.0.2.50",
                AWAIR_STOCK_PATH=str(stock),
                AWAIR_IMAGE_PATH=str(root / "state" / "custom.bin"),
                AWAIR_STATE_PATH=str(root / "state"),
                AWAIR_TLS_PORT=8443,
                AWAIR_MQTT_PORT=1883,
            )
            def fake_patch(_in_path, out_path, _server, https_port, mqtt_port, mqtt_reboot_timeout):
                content = f"image:{https_port}:{mqtt_port}".encode()
                Path(out_path).write_bytes(content)
                return SimpleNamespace(
                    firmware_version=patch_firmware.PATCHED_FIRMWARE_VERSION,
                    stock_firmware_version="1.6.1",
                    md5_hex=hashlib.md5(content).hexdigest(),
                    size_after=len(content),
                    changes=[],
                )

            with mock.patch.object(patch_firmware, "patch", side_effect=fake_patch) as patch_mock:
                image.ensure_image(cfg)
                cfg.AWAIR_TLS_PORT = 9443
                meta = image.ensure_image(cfg)
            self.assertEqual(patch_mock.call_count, 2)
            self.assertEqual(meta["https_port"], 9443)

    def test_mqtt_reboot_timeout_is_forwarded_and_invalidates_cache(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            stock = root / "stock.elf"
            stock.write_bytes(b"verified fixture")
            cfg = SimpleNamespace(
                AWAIR_SERVER_IP="192.0.2.50",
                AWAIR_STOCK_PATH=str(stock),
                AWAIR_IMAGE_PATH=str(root / "state" / "custom.bin"),
                AWAIR_STATE_PATH=str(root / "state"),
                AWAIR_MQTT_REBOOT_TIMEOUT=None,
            )
            seen = []
            def fake_patch(_in_path, out_path, _server, https_port=443, mqtt_port=1883,
                           mqtt_reboot_timeout=None):
                seen.append(mqtt_reboot_timeout)
                content = f"image:{mqtt_reboot_timeout}".encode()
                Path(out_path).write_bytes(content)
                return SimpleNamespace(
                    firmware_version=patch_firmware.PATCHED_FIRMWARE_VERSION,
                    stock_firmware_version="1.6.1",
                    md5_hex=hashlib.md5(content).hexdigest(),
                    size_after=len(content),
                    changes=[],
                )

            with mock.patch.object(patch_firmware, "patch", side_effect=fake_patch):
                image.ensure_image(cfg)
                image.ensure_image(cfg)
                cfg.AWAIR_MQTT_REBOOT_TIMEOUT = 3600
                meta = image.ensure_image(cfg)
            self.assertEqual(seen, [None, 3600])
            self.assertEqual(meta["mqtt_reboot_timeout"], 3600)


if __name__ == "__main__":
    unittest.main()
