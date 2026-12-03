"""Entry point: python3 -m server. Starts HTTPS and the MQTT broker."""

import logging
import sys
import threading

from server import image
from server.admin import serve_admin
from server.config import load_config, parse_upstream
from server.heap_monitor import HeapMonitor
from server.http_tls import make_tls_context, serve_tls
from server.mqtt_broker import serve as serve_mqtt


def main():
    try:
        cfg = load_config()
    except ValueError as exc:
        sys.exit(f"config error: {exc}")

    logging.basicConfig(
        level=cfg.AWAIR_LOG_LEVEL,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    log = logging.getLogger("awair.server")

    image.ensure_cert(cfg)
    meta = image.ensure_image(cfg)
    tls_context = make_tls_context(cfg)

    threads = [
        threading.Thread(target=serve_tls, args=(cfg,), kwargs={"tls_context": tls_context},
                         name="https", daemon=True),
        threading.Thread(
            target=serve_mqtt,
            args=(cfg.AWAIR_BIND_ADDR, cfg.AWAIR_MQTT_PORT, logging.getLogger("awair.mqtt")),
            kwargs={"mode": cfg.AWAIR_MQTT_MODE, "upstream": parse_upstream(cfg.AWAIR_MQTT_UPSTREAM),
                    "tls_context": tls_context},
            name="mqtt",
            daemon=True,
        ),
    ]
    if getattr(cfg, "AWAIR_HEAP_POLL_INTERVAL", 60):
        threads.append(threading.Thread(
            target=HeapMonitor(cfg, logging.getLogger("awair.heap")).run, name="heap", daemon=True,
        ))
    log.info(
        "server up: firmware=%s (stock=%s) image sha256=%s md5=%s target=%s | HTTPS :%d | MQTT :%d (%s)",
        meta["firmware_version"], meta.get("stock_firmware_version", "unknown"),
        meta["sha256"], meta["md5"], cfg.AWAIR_SERVER_IP, cfg.AWAIR_TLS_PORT,
        cfg.AWAIR_MQTT_PORT, cfg.AWAIR_MQTT_MODE,
    )
    if cfg.AWAIR_ADMIN_KEY:
        threads.append(threading.Thread(
            target=serve_admin, args=(cfg, logging.getLogger("awair.admin")), name="admin", daemon=True,
        ))
        log.info("admin UI: %s:%s (key set)", cfg.AWAIR_BIND_ADDR, cfg.AWAIR_ADMIN_PORT)
    for t in threads:
        t.start()
    for t in threads:
        t.join()


if __name__ == "__main__":
    main()
