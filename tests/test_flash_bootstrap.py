"""Safe unit coverage for downloading and bootstrapping the Docker firmware."""
import base64
import contextlib
import hashlib
import io
import os
import runpy
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

import bootstrap as flasher
import patch_firmware


def elf32_arm():
    image = bytearray(b"F" * 5200)
    image[:16] = b"\x7fELF" + bytes((1, 1, 1, 0)) + bytes(8)
    image[18:20] = (40).to_bytes(2, "little")
    return bytes(image)


def response_for(image=None, **overrides):
    image = elf32_arm() if image is None else image
    headers = {
        "Content-Length": str(len(image)),
        "Content-MD5": base64.b64encode(hashlib.md5(image).digest()).decode("ascii"),
        "X-Awair-Firmware-Version": patch_firmware.PATCHED_FIRMWARE_VERSION,
        "X-Awair-Server-Host": "192.0.2.50",
        "X-Awair-HTTPS-Port": "8443",
        "X-Awair-MQTT-Port": "1883",
        "X-Awair-Image-SHA256": hashlib.sha256(image).hexdigest(),
    }
    headers.update(overrides)

    class FakeResponse:
        status = 200

        def __init__(self):
            self.headers = headers

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return image

    return FakeResponse()


class FakeConsole:
    instances = []
    open_error = None
    read_result = None
    read_results = None

    def __init__(self, port, baud):
        if self.open_error:
            raise self.open_error
        self.port = port
        self.commands = []
        self.closed = False
        self.instances.append(self)

    def wake(self):
        return ""

    def send(self, line):
        self.commands.append(line)
        return ""

    def read_until(self, seconds, needle=None):
        if self.read_results is not None:
            return self.read_results.pop(0) if self.read_results else ""
        if self.read_result is not None:
            return self.read_result
        if needle:
            return needle
        return ("[CON_MON] Finished Initialisation with the following:\n"
                " * Boot Type: Normal Boot\n * Enabled: Yes\n")

    def close(self):
        self.closed = True


def flash_args(**overrides):
    values = dict(cmd="flash", port="FAKE", baud=115200, ssid="test-wifi", psk="never-print-me",
                  security="WPA2-AES-PSK", image=None, server="192.0.2.50", fw_host=None,
                  serve_ip="192.0.2.10", https_port=8443, mqtt_port=1883, ca_cert=None,
                  wifi_wait=0, ota_timeout=0, reboot_wait=1,
                  no_reprovision=False, yes=True)
    values.update(overrides)
    return SimpleNamespace(**values)


class SecretResolutionTests(unittest.TestCase):
    def test_local_dotenv_credentials_and_cli_environment_precedence(self):
        with tempfile.TemporaryDirectory() as workdir, tempfile.TemporaryDirectory() as home_dir:
            dotenv = os.path.join(workdir, ".env")
            with open(dotenv, "w") as fh:
                fh.write("WIFI_SSID=dotenv-network\nWIFI_PASSWORD=dotenv-pass\n")
            legacy_dir = os.path.join(home_dir, ".config", "awair")
            os.makedirs(legacy_dir)
            with open(os.path.join(legacy_dir, "secrets.env"), "w") as fh:
                fh.write("WIFI_SSID=legacy-network\nWIFI_PASSWORD=legacy-pass\n")
            with mock.patch.object(flasher.os, "getcwd", return_value=workdir), \
                 mock.patch.dict(os.environ, {"HOME": home_dir}, clear=True):
                isolated = runpy.run_path(flasher.__file__, run_name="bootstrap_config_test")
                resolve = isolated["_resolve_secret"]
                self.assertEqual(resolve(None, "WIFI_SSID"), "dotenv-network")
                self.assertEqual(resolve(None, "WIFI_PASSWORD"), "dotenv-pass")
                os.environ["WIFI_SSID"] = "environment-network"
                self.assertEqual(resolve(None, "WIFI_SSID"), "environment-network")
                self.assertEqual(resolve("cli-network", "WIFI_SSID"), "cli-network")
                del os.environ["WIFI_SSID"]
                os.unlink(dotenv)
                self.assertIsNone(resolve(None, "WIFI_SSID"))
                self.assertIsNone(resolve(None, "WIFI_PASSWORD"))


class BootstrapDownloadTests(unittest.TestCase):
    def setUp(self):
        FakeConsole.instances = []
        FakeConsole.open_error = None
        FakeConsole.read_result = None
        FakeConsole.read_results = None

    def test_public_download_validates_metadata_and_exact_bytes(self):
        image = elf32_arm()
        fake_response = response_for(image)
        with mock.patch.object(flasher, "_resolve_secret", return_value="secret-admin-key"), \
             mock.patch.object(flasher.urllib.request, "urlopen", return_value=fake_response) as urlopen, \
             mock.patch.object(flasher, "_bootstrap_ssl_context", return_value="tls-context"):
            got = flasher._download_image("192.0.2.50", 8443, 1883, flash_args())
        self.assertEqual(got, image)
        request = urlopen.call_args.args[0]
        self.assertEqual(request.full_url, "https://192.0.2.50:8443/bootstrap/firmware")
        self.assertIsNone(request.get_header("Authorization"))
        self.assertEqual(urlopen.call_args.kwargs, dict(timeout=flasher.BOOTSTRAP_TIMEOUT, context="tls-context"))
        self.assertEqual(urlopen.call_count, 1)

    def test_each_metadata_and_integrity_mismatch_is_rejected(self):
        cases = [
            ("Content-Length", "1", "Content-Length"),
            ("Content-MD5", "wrong", "MD5"),
            ("X-Awair-Image-SHA256", "wrong", "SHA-256"),
            ("X-Awair-Firmware-Version", "1.4.1", f"version {patch_firmware.PATCHED_FIRMWARE_VERSION}"),
            ("X-Awair-Server-Host", "192.0.2.77", "does not match"),
            ("X-Awair-HTTPS-Port", "9443", "HTTPS port"),
            ("X-Awair-MQTT-Port", "1884", "MQTT port"),
        ]
        for header, value, message in cases:
            with self.subTest(header=header):
                with mock.patch.object(flasher, "_resolve_secret", return_value="admin"), \
                     mock.patch.object(flasher.urllib.request, "urlopen", return_value=response_for(**{header: value})), \
                     mock.patch.object(flasher, "_bootstrap_ssl_context", return_value=object()):
                    with self.assertRaisesRegex(RuntimeError, message):
                        flasher._download_image("192.0.2.50", 8443, 1883, flash_args())

    def test_rejects_non_arm_elf_and_missing_required_headers(self):
        invalid = bytearray(elf32_arm())
        invalid[18:20] = (3).to_bytes(2, "little")
        with mock.patch.object(flasher, "_resolve_secret", return_value="admin"), \
             mock.patch.object(flasher.urllib.request, "urlopen", return_value=response_for(bytes(invalid))), \
             mock.patch.object(flasher, "_bootstrap_ssl_context", return_value=object()):
            with self.assertRaisesRegex(RuntimeError, "ELF32 ARM"):
                flasher._download_image("192.0.2.50", 8443, 1883, flash_args())

        missing = response_for()
        del missing.headers["Content-Length"]
        with mock.patch.object(flasher, "_resolve_secret", return_value="admin"), \
             mock.patch.object(flasher.urllib.request, "urlopen", return_value=missing), \
             mock.patch.object(flasher, "_bootstrap_ssl_context", return_value=object()):
            with self.assertRaisesRegex(RuntimeError, "missing Content-Length"):
                flasher._download_image("192.0.2.50", 8443, 1883, flash_args())

    def test_tls_defaults_to_unverified_context_and_explicit_ca_is_verified(self):
        context = flasher._bootstrap_ssl_context(flash_args())
        self.assertEqual(context.verify_mode, flasher.ssl.CERT_NONE)
        self.assertFalse(context.check_hostname)

        verified = flasher.ssl.SSLContext(flasher.ssl.PROTOCOL_TLS_CLIENT)
        with mock.patch.object(flasher.ssl, "create_default_context", return_value=verified) as create:
            self.assertIs(flasher._bootstrap_ssl_context(flash_args(ca_cert="root.pem")), verified)
        create.assert_called_once_with(cafile="root.pem")
        self.assertEqual(verified.verify_mode, flasher.ssl.CERT_REQUIRED)
        self.assertTrue(verified.check_hostname)

    def test_ca_certificate_resolves_from_environment_and_dotenv(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_file = os.path.join(tmp, ".env")
            with open(env_file, "w", encoding="utf-8") as fh:
                fh.write("AWAIR_BOOTSTRAP_CA_CERT=dotenv-root.pem\n")
            with mock.patch.dict(os.environ, {"AWAIR_BOOTSTRAP_CA_CERT": "env-root.pem"}), \
                 mock.patch.object(flasher, "SECRET_FILES", [env_file]), \
                 mock.patch.object(flasher.ssl, "create_default_context", return_value="verified") as create:
                self.assertEqual(flasher._bootstrap_ssl_context(flash_args()), "verified")
            create.assert_called_once_with(cafile="env-root.pem")

            with mock.patch.dict(os.environ, {}, clear=True), \
                 mock.patch.object(flasher, "SECRET_FILES", [env_file]), \
                 mock.patch.object(flasher.ssl, "create_default_context", return_value="verified") as create:
                self.assertEqual(flasher._bootstrap_ssl_context(flash_args()), "verified")
            create.assert_called_once_with(cafile="dotenv-root.pem")

    def test_bad_ca_fails_closed(self):
        with mock.patch.object(flasher, "_resolved_config", return_value="missing-root.pem"), \
             mock.patch.object(flasher.ssl, "create_default_context", side_effect=OSError("bad CA")):
            with self.assertRaisesRegex(RuntimeError, "cannot load bootstrap CA certificate"):
                flasher._bootstrap_ssl_context(flash_args())

    def test_download_does_not_require_admin_key(self):
        fake_response = response_for()
        with mock.patch.object(flasher, "_resolve_secret", return_value=None) as resolve_secret, \
             mock.patch.object(flasher.urllib.request, "urlopen", return_value=fake_response) as urlopen, \
             mock.patch.object(flasher, "_bootstrap_ssl_context", return_value=object()):
            image = flasher._download_image("192.0.2.50", 8443, 1883, flash_args())
        self.assertEqual(image, elf32_arm())
        resolve_secret.assert_not_called()
        self.assertIsNone(urlopen.call_args.args[0].get_header("Authorization"))

    def test_http_endpoint_failure_is_reported_actionably(self):
        for code, expected in ((401, "HTTP 401"), (404, "endpoint yet")):
            with self.subTest(code=code):
                error = flasher.urllib.error.HTTPError("https://host", code, "failed", {}, None)
                with mock.patch.object(flasher.urllib.request, "urlopen", side_effect=error), \
                     mock.patch.object(flasher, "_bootstrap_ssl_context", return_value=object()):
                    with self.assertRaisesRegex(RuntimeError, expected):
                        flasher._download_image("192.0.2.50", 8443, 1883, flash_args())

    def test_default_flow_has_no_local_firmware_builder_dependency(self):
        self.assertFalse(hasattr(flasher, "_build_image"))
        self.assertFalse(hasattr(flasher, "patch_firmware"))

    def test_device_id_parser_accepts_integer_and_rejects_invalid_values(self):
        self.assertEqual(flasher._parse_device_id("424242"), 424242)
        self.assertEqual(flasher._parse_device_id("4294967295"), 0xFFFFFFFF)
        for value in ("1.5", "1_2", "0", "-1", "4294967296", "not-an-id"):
            with self.subTest(value=value), self.assertRaises(flasher.argparse.ArgumentTypeError):
                flasher._parse_device_id(value)

    def test_invalid_device_id_stops_flash_before_download_or_uart(self):
        with mock.patch.object(flasher, "_download_image") as download, \
             mock.patch.object(flasher, "Console", FakeConsole):
            with self.assertRaisesRegex(SystemExit, "device ID"):
                flasher.do_flash(flash_args(device_id=-1))
        download.assert_not_called()
        self.assertEqual(FakeConsole.instances, [])

    def test_timeout_is_actionable_and_never_opens_uart_or_local_server(self):
        args = flash_args()
        resolver = lambda cli, *keys: cli if cli else ("admin" if "AWAIR_ADMIN_KEY" in keys else None)
        with mock.patch.object(flasher, "_resolve_secret", side_effect=resolver), \
             mock.patch.object(flasher.urllib.request, "urlopen", side_effect=TimeoutError("timed out")), \
             mock.patch.object(flasher, "_bootstrap_ssl_context", return_value=object()), \
             mock.patch.object(flasher, "_start_checked_server") as start_server, \
             mock.patch.object(flasher, "Console") as console:
            with self.assertRaisesRegex(RuntimeError, "check Docker reachability"):
                flasher.do_flash(args)
        start_server.assert_not_called()
        console.assert_not_called()

    def test_download_failure_does_not_start_local_server_or_touch_uart(self):
        args = flash_args()
        with mock.patch.object(flasher, "_download_image", side_effect=RuntimeError("bad image")), \
             mock.patch.object(flasher, "_start_checked_server") as start_server, \
             mock.patch.object(flasher, "Console") as console:
            with self.assertRaisesRegex(RuntimeError, "bad image"):
                flasher.do_flash(args)
        start_server.assert_not_called()
        console.assert_not_called()

    def test_default_flow_serves_exact_docker_bytes_then_provisions_temporary_and_permanent_hosts(self):
        args = flash_args()
        image = elf32_arm()
        local_server = object()
        with mock.patch.object(flasher, "_download_image", return_value=image) as download, \
             mock.patch.object(flasher, "_start_checked_server", return_value=local_server) as start_server, \
             mock.patch.object(flasher, "_close_server") as close_server, \
             mock.patch.object(flasher, "Console", FakeConsole), \
             mock.patch.object(flasher, "provision", side_effect=[True, True]) as provision:
            flasher.do_flash(args)

        download.assert_called_once_with("192.0.2.50", 8443, 1883, args)
        start_server.assert_called_once_with(image)
        # Factory window points OTA and MQTT at this machine (serve_ip); the post-reboot
        # re-provision on the patched image uses the permanent host for both.
        self.assertEqual(provision.call_args_list[0].args[2:], ("192.0.2.10", "192.0.2.10"))
        self.assertEqual(provision.call_args_list[1].args[2:], ("192.0.2.50", "192.0.2.50"))
        self.assertEqual(provision.call_args_list[0].kwargs, {"factory_mode": True})
        self.assertEqual(provision.call_args_list[1].kwargs, {"factory_mode": False})
        self.assertIn("ota_app", FakeConsole.instances[0].commands)
        self.assertTrue(FakeConsole.instances[0].closed)
        close_server.assert_called_once_with(local_server)

    def test_post_ota_ready_accepts_timestamped_report_split_across_uart_reads(self):
        FakeConsole.read_results = [
            "stale [CON_MON] Finished Initialisation with the following:\n"
            " * Boot Type: Normal Boot\n * Enabled: Yes\nUpgrade completed\n"
            "2000-01-01 00:00:00 [CON_MON] Finished Initialisation with the following:\r\n"
            "2000-01-01 00:00:00 * Boot Type: Normal ",
            "Boot\r\n2000-01-01 00:00:00 * Enabled: Yes\r\n",
        ]
        args = flash_args(reboot_wait=1)
        with mock.patch.object(flasher, "_download_image", return_value=elf32_arm()), \
             mock.patch.object(flasher, "_start_checked_server", return_value=object()), \
             mock.patch.object(flasher, "_close_server"), \
             mock.patch.object(flasher, "Console", FakeConsole), \
             mock.patch.object(flasher, "provision", side_effect=[True, True]) as provision, \
             contextlib.redirect_stdout(io.StringIO()):
            flasher.do_flash(args)
        self.assertEqual(provision.call_count, 2)
        self.assertTrue(FakeConsole.instances[0].closed)

    def test_incomplete_post_ota_logs_timeout_without_reprovisioning(self):
        for boot_log in (
                "Mainloop inited\n",
                "[CON_MON] Finished Initialisation with the following:\n",
                "[CON_MON] Finished Initialisation with the following:\n * Boot Type: Normal Boot\n"):
            with self.subTest(boot_log=boot_log):
                FakeConsole.instances = []
                FakeConsole.read_results = ["Upgrade completed\n", boot_log]
                server = object()
                args = flash_args(reboot_wait=0.01)
                with mock.patch.object(flasher, "_download_image", return_value=elf32_arm()), \
                     mock.patch.object(flasher, "_start_checked_server", return_value=server), \
                     mock.patch.object(flasher, "_close_server") as close_server, \
                     mock.patch.object(flasher, "Console", FakeConsole), \
                     mock.patch.object(flasher, "provision", return_value=True) as provision, \
                     contextlib.redirect_stdout(io.StringIO()):
                    with self.assertRaisesRegex(SystemExit, "post-OTA readiness timeout"):
                        flasher.do_flash(args)
                self.assertEqual(provision.call_count, 1)
                self.assertTrue(FakeConsole.instances[0].closed)
                close_server.assert_called_once_with(server)

    def test_local_handler_serves_exact_image_bytes_and_digest(self):
        image = elf32_arm()
        handler_type = flasher._make_handler(image, base64.b64encode(hashlib.md5(image).digest()).decode())

        class FakeHandler:
            def __init__(self):
                self.status = None
                self.headers = {}
                self.body = io.BytesIO()
                self.wfile = self.body

            def send_response(self, status):
                self.status = status

            def send_header(self, name, value):
                self.headers[name] = value

            def end_headers(self):
                pass

        class TestHandler(handler_type):
            send_response = FakeHandler.send_response
            send_header = FakeHandler.send_header
            end_headers = FakeHandler.end_headers

        handler = object.__new__(TestHandler)
        handler.__dict__.update(FakeHandler().__dict__)
        handler.do_GET()
        self.assertEqual(handler.status, 200)
        self.assertEqual(handler.body.getvalue(), image)
        self.assertEqual(handler.headers["Content-Length"], str(len(image)))
        self.assertEqual(handler.headers["Content-MD5"], base64.b64encode(hashlib.md5(image).digest()).decode())

    def test_console_open_failure_closes_local_server(self):
        server = object()
        with mock.patch.object(flasher, "_download_image", return_value=elf32_arm()), \
             mock.patch.object(flasher, "_start_checked_server", return_value=server), \
             mock.patch.object(flasher, "_close_server") as close_server, \
             mock.patch.object(flasher, "Console", side_effect=OSError("serial unavailable")):
            with self.assertRaisesRegex(OSError, "serial unavailable"):
                flasher.do_flash(flash_args())
        close_server.assert_called_once_with(server)

    def test_explicit_offline_image_is_supported_without_docker_download(self):
        args = flash_args(image="unused.bin")
        image = elf32_arm()
        with mock.patch.object(flasher, "_load_image", return_value=image), \
             mock.patch.object(flasher, "_download_image") as download, \
             mock.patch.object(flasher, "_start_checked_server", return_value=object()), \
             mock.patch.object(flasher, "_close_server"), \
             mock.patch.object(flasher, "Console", FakeConsole), \
             mock.patch.object(flasher, "provision", return_value=True):
            flasher.do_flash(args)
        download.assert_not_called()

    def test_explicit_legacy_fw_host_skips_download_and_local_server(self):
        args = flash_args(fw_host="192.0.2.70")
        with mock.patch.object(flasher, "_download_image") as download, \
             mock.patch.object(flasher, "_start_checked_server") as start_server, \
             mock.patch.object(flasher, "Console", FakeConsole), \
             mock.patch.object(flasher, "provision", return_value=True) as provision:
            flasher.do_flash(args)
        download.assert_not_called()
        start_server.assert_not_called()
        self.assertEqual(provision.call_args_list[0].args[2:], ("192.0.2.70", "192.0.2.50"))

    def test_wifi_not_ready_skips_uart_ota(self):
        args = flash_args()
        with mock.patch.object(flasher, "_download_image", return_value=elf32_arm()), \
             mock.patch.object(flasher, "_start_checked_server", return_value=object()), \
             mock.patch.object(flasher, "_close_server"), \
             mock.patch.object(flasher, "Console", FakeConsole), \
             mock.patch.object(flasher, "provision", return_value=False), \
             contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(SystemExit, "wifi not up"):
                flasher.do_flash(args)
        self.assertNotIn("ota_app", FakeConsole.instances[0].commands)

    def test_initial_provision_uses_factory_mode_and_normal_provision_stores_normal_boot(self):
        args = flash_args()
        with mock.patch.object(flasher, "wait_for_wifi", return_value=True):
            factory = FakeConsole("FAKE", 115200)
            self.assertTrue(flasher.provision(factory, args, "192.0.2.10", factory_mode=True))
            self.assertIn("tmode t1", factory.commands)
            self.assertNotIn("tmode off", factory.commands)

            normal = FakeConsole("FAKE", 115200)
            self.assertTrue(flasher.provision(normal, args, "192.0.2.50", factory_mode=False))
            self.assertIn("tmode off", normal.commands)
            self.assertIn("set_boot 0", normal.commands)
            self.assertNotIn("tmode t1", normal.commands)

    def test_device_id_is_set_during_provision_only_when_requested(self):
        with mock.patch.object(flasher, "wait_for_wifi", return_value=True):
            requested = FakeConsole("FAKE", 115200)
            self.assertTrue(flasher.provision(requested, flash_args(device_id=424242),
                                              "192.0.2.10", factory_mode=True))
            self.assertIn("set_dev_id 424242", requested.commands)
            self.assertLess(requested.commands.index("set_dev_id 424242"),
                            requested.commands.index("set_wlan test-wifi WPA2-AES-PSK never-print-me"))

            omitted = FakeConsole("FAKE", 115200)
            self.assertTrue(flasher.provision(omitted, flash_args(),
                                              "192.0.2.10", factory_mode=True))
            self.assertFalse(any(command.startswith("set_dev_id ") for command in omitted.commands))

    def test_standalone_provision_sets_normal_mode_and_boot(self):
        args = SimpleNamespace(port="FAKE", baud=115200, ssid="test-wifi", psk="secret",
                               fw_host="192.0.2.50", wifi_wait=0, security="WPA2-AES-PSK")
        with mock.patch.object(flasher, "_resolve_secret", side_effect=lambda v, *keys: v), \
             mock.patch.object(flasher, "Console", FakeConsole), \
             mock.patch.object(flasher, "wait_for_wifi", return_value=True):
            flasher.do_provision(args)
        self.assertIn("tmode off", FakeConsole.instances[-1].commands)
        self.assertIn("set_boot 0", FakeConsole.instances[-1].commands)
        self.assertNotIn("tmode t1", FakeConsole.instances[-1].commands)


if __name__ == "__main__":
    unittest.main()
