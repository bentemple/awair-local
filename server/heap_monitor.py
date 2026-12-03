"""Poll the free-heap telemetry that patched firmware adds to the local API.

Patched devices include an optional integer "heap" field (free heap in bytes) in
GET http://<device>/air-data/latest. This module samples that field for every
known device on a fixed cadence, keeps a bounded ring buffer of recent samples
per device in <state>/heap.json, and never raises on device faults.
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import threading
import time

from server.device_settings import _MAX_TIMEOUT, _get_json, _validated_ip
from server.mqtt_broker import BROKER_REGISTRY

HEAP_PATH = "/air-data/latest"
HEAP_TIMEOUT = 1.5
DEFAULT_POLL_INTERVAL = 60
HISTORY_SECONDS = 24 * 3600
TREND_WINDOW_SECONDS = 3600
GREEN_KB_DEFAULT = 60
YELLOW_KB_DEFAULT = 30
# Sanity cap: an Awair Element heap is far below this; larger values are firmware faults.
MAX_HEAP_BYTES = 64 * 1024 * 1024

_DEVICE_ID_RE = re.compile(r"[0-9]{1,20}")


def parse_heap(payload) -> int | None:
    """Return the optional integer "heap" field (free bytes), or None when absent/malformed."""
    if not isinstance(payload, dict):
        return None
    value = payload.get("heap")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            return None
        value = int(value)
    if value < 0 or value > MAX_HEAP_BYTES:
        return None
    return value


def classify_heap(heap_bytes, green_kb=GREEN_KB_DEFAULT, yellow_kb=YELLOW_KB_DEFAULT):
    """Return "ok" (green, > green_kb), "low" (red, < yellow_kb), "warn" (between) or None."""
    if heap_bytes is None:
        return None
    if heap_bytes > green_kb * 1024:
        return "ok"
    if heap_bytes < yellow_kb * 1024:
        return "low"
    return "warn"


def read_device_heap(peer_ip, timeout: float = HEAP_TIMEOUT) -> int | None:
    """Return the free heap bytes a device reports, or None when unknown. Never raises.

    Like read_device_settings, this only contacts the literal IP supplied: direct
    request, no redirects, no proxy environment, bounded timeout and response size.
    """
    try:
        _, host = _validated_ip(peer_ip)
    except (TypeError, ValueError):
        return None
    try:
        requested_timeout = float(timeout)
        if not math.isfinite(requested_timeout) or requested_timeout <= 0:
            return None
        bounded_timeout = min(requested_timeout, _MAX_TIMEOUT)
    except (TypeError, ValueError, OverflowError):
        return None
    try:
        payload = _get_json(f"http://{host}:80{HEAP_PATH}", bounded_timeout)
    except Exception:
        return None
    return parse_heap(payload)


def max_samples(interval: float) -> int:
    """Return how many samples cover HISTORY_SECONDS at the given poll interval."""
    return HISTORY_SECONDS // max(1, int(interval)) + 1


def trim_samples(samples, now=None, interval: float = DEFAULT_POLL_INTERVAL):
    """Drop samples older than HISTORY_SECONDS and cap the list to the ring size."""
    now = time.time() if now is None else now
    floor = now - HISTORY_SECONDS
    return [s for s in samples if s[0] >= floor][-max_samples(interval):]


def heap_trend(samples, now=None):
    """Return the free-heap delta (bytes) over the last hour, or None with < 2 good samples."""
    now = time.time() if now is None else now
    good = [s for s in samples if s[1] is not None and s[0] >= now - TREND_WINDOW_SECONDS]
    if len(good) < 2:
        return None
    return good[-1][1] - good[0][1]


def read_heap_state(path) -> dict:
    """Return {device_id: [[epoch_seconds, heap_bytes_or_None], ...]} from path; {} if unreadable."""
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    state = {}
    for device_id, samples in data.items():
        if not _DEVICE_ID_RE.fullmatch(str(device_id)) or not isinstance(samples, list):
            continue
        kept = []
        for sample in samples:
            if (isinstance(sample, list) and len(sample) == 2
                    and isinstance(sample[0], (int, float)) and not isinstance(sample[0], bool)
                    and (sample[1] is None or (isinstance(sample[1], int) and not isinstance(sample[1], bool)))):
                kept.append([float(sample[0]), sample[1]])
        if kept:
            state[str(device_id)] = kept
    return state


def write_heap_state(path, state) -> None:
    """Write the sample state atomically via temp file + rename; faults are the caller's."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f, separators=(",", ":"))
    os.replace(tmp, path)


class HeapMonitor:
    """Background poller sampling each known device's free heap into <state>/heap.json."""

    def __init__(self, cfg, log=None, registry=BROKER_REGISTRY, interval=None):
        self.cfg = cfg
        self.log = log or logging.getLogger("awair.heap")
        self.registry = registry
        self.interval = interval if interval is not None else getattr(
            cfg, "AWAIR_HEAP_POLL_INTERVAL", DEFAULT_POLL_INTERVAL) or DEFAULT_POLL_INTERVAL
        self.state_path = os.path.join(cfg.AWAIR_STATE_PATH, "heap.json")
        self._stop = threading.Event()

    def stop(self):
        self._stop.set()

    def device_targets(self):
        """Map device id -> best known IP: live MQTT peer first, then the last recorded IP."""
        try:
            with open(os.path.join(self.cfg.AWAIR_STATE_PATH, "devices.json")) as f:
                devices = json.load(f)
            if not isinstance(devices, dict):
                devices = {}
        except (OSError, ValueError):
            devices = {}
        targets = {}
        ids = set(devices) | set(self.registry.status())
        for device_id in ids:
            if not _DEVICE_ID_RE.fullmatch(str(device_id)):
                continue
            mqtt = self.registry.status().get(device_id)
            peer = mqtt.get("peer") if mqtt else None
            candidate = peer[0] if isinstance(peer, (tuple, list)) and peer else None
            info = devices.get(device_id)
            candidate = candidate or (info.get("last_ip") if isinstance(info, dict) else None)
            if candidate:
                targets[str(device_id)] = str(candidate)
        return targets

    def poll_once(self, now=None):
        """Sample every known device once, merge into the persisted ring buffer, return the state."""
        now = time.time() if now is None else now
        state = read_heap_state(self.state_path)
        for device_id, ip in self.device_targets().items():
            try:
                heap = read_device_heap(ip)
            except Exception:
                heap = None
            state[device_id] = trim_samples(state.get(device_id, []) + [[now, heap]],
                                             now, self.interval)
        for device_id in list(state):
            state[device_id] = trim_samples(state[device_id], now, self.interval)
        try:
            write_heap_state(self.state_path, state)
        except OSError:
            self.log.warning("could not persist heap samples to %s", self.state_path)
        return state

    def run(self):
        """Poll until stop() is set; every fault is logged and swallowed so the thread survives."""
        self.log.info("heap monitor: every %ss -> %s", self.interval, self.state_path)
        while not self._stop.is_set():
            try:
                self.poll_once()
            except Exception:
                self.log.warning("heap poll failed", exc_info=True)
            self._stop.wait(self.interval)
