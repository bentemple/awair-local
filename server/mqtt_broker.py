"""Minimal MQTT 3.1.1 broker and transparent TCP relay for the Awair Element."""

import socket
import ssl
import struct
import threading
import re
from dataclasses import dataclass, field

PKT_CONNECT = 1
PKT_PUBLISH = 3
PKT_PUBACK = 4
PKT_SUBSCRIBE = 8
PKT_UNSUBSCRIBE = 10
PKT_PINGREQ = 12
PKT_DISCONNECT = 14

CONNACK_ACCEPTED = bytes([0x20, 0x02, 0x00, 0x00])
PINGRESP = bytes([0xD0, 0x00])
TLS_HANDSHAKE_TIMEOUT = 10
DEFAULT_KEEPALIVE_SECONDS = 60
KEEPALIVE_GRACE_FACTOR = 1.5
MIN_READ_TIMEOUT_SECONDS = 1.0
MAX_READ_TIMEOUT_SECONDS = 600

_DEVICE_CLIENT_ID = re.compile(r"(?:^|/)device-awair-element-([0-9]{1,20})$")
_DEVICE_ID = re.compile(r"(?:^|/)([0-9]{1,20})(?:/|$)")
MAX_PENDING_RECEIPTS = 256


def _mqtt_string(body, offset):
    """Read an MQTT UTF-8 string from body and return (value, next offset)."""
    if offset + 2 > len(body):
        raise ValueError("truncated MQTT string length")
    size = struct.unpack_from(">H", body, offset)[0]
    start, end = offset + 2, offset + 2 + size
    if end > len(body):
        raise ValueError("truncated MQTT string")
    return body[start:end].decode("utf-8"), end


def _mqtt_binary(body, offset):
    """Skip an MQTT binary-data field and return its next offset."""
    if offset + 2 > len(body):
        raise ValueError("truncated MQTT binary length")
    size = struct.unpack_from(">H", body, offset)[0]
    end = offset + 2 + size
    if end > len(body):
        raise ValueError("truncated MQTT binary field")
    return end


def _read_timeout_for_keepalive(keepalive):
    """Return 1.5x the keepalive as a read timeout; keepalive <= 0 uses 60s, clamped to [1, 600]."""
    if keepalive <= 0:
        keepalive = DEFAULT_KEEPALIVE_SECONDS
    timeout = keepalive * KEEPALIVE_GRACE_FACTOR
    return min(max(timeout, MIN_READ_TIMEOUT_SECONDS), MAX_READ_TIMEOUT_SECONDS)


def _connect_identity(body):
    """Return (client_id, device_id, keepalive) from an MQTT CONNECT body."""
    protocol, i = _mqtt_string(body, 0)
    if protocol not in ("MQTT", "MQIsdp") or i + 4 > len(body):
        raise ValueError("invalid MQTT CONNECT variable header")
    level, flags = body[i], body[i + 1]
    (keepalive,) = struct.unpack_from(">H", body, i + 2)
    i += 4  # protocol level, connect flags, keepalive
    client_id, i = _mqtt_string(body, i)
    match = _DEVICE_CLIENT_ID.search(client_id)
    device_id = match.group(1) if match else None

    # The CONNECT client ID is preferred, but some firmware revisions identify
    # the device in the Last Will topic instead.
    if flags & 0x04:
        will_topic, i = _mqtt_string(body, i)
        i = _mqtt_binary(body, i)
        if device_id is None:
            matches = list(_DEVICE_ID.finditer(will_topic))
            if matches:
                device_id = matches[-1].group(1)
    # Skip optional username/password fields to reject malformed CONNECTs now.
    if flags & 0x80:
        _, i = _mqtt_string(body, i)
    if flags & 0x40:
        i = _mqtt_binary(body, i)
    if i != len(body):
        raise ValueError("unexpected bytes in MQTT CONNECT")
    return client_id, device_id, keepalive


def _topic_matches(topic_filter, topic):
    """Apply MQTT's + and # wildcards to a topic filter."""
    filt = topic_filter.split("/")
    parts = topic.split("/")
    for n, part in enumerate(filt):
        if part == "#":
            return n == len(filt) - 1
        if n >= len(parts) or (part != "+" and part != parts[n]):
            return False
    return len(parts) == len(filt)


def _qos0_publish(topic, payload):
    topic_bytes = topic.encode("utf-8")
    body = struct.pack(">H", len(topic_bytes)) + topic_bytes + payload
    return bytes([0x30]) + encode_remaining_length(len(body)) + body


def _qos1_publish(topic, payload, packet_id):
    topic_bytes = topic.encode("utf-8")
    body = struct.pack(">H", len(topic_bytes)) + topic_bytes + struct.pack(">H", packet_id) + payload
    return bytes([0x32]) + encode_remaining_length(len(body)) + body


@dataclass
class BrokerClient:
    client_id: str
    device_id: str | None
    peer: object
    conn: object
    subscriptions: dict = field(default_factory=dict)
    send_lock: object = field(default_factory=threading.Lock)
    keepalive: int = 0
    pending_receipts: dict = field(default_factory=dict)
    retired_packet_ids: set = field(default_factory=set)
    active_packet_ids: set = field(default_factory=set)
    next_packet_id: int = 1

    def send(self, data):
        with self.send_lock:
            self.conn.sendall(data)


class BrokerRegistry:
    """Thread-safe view of active bundled-broker clients and their subscriptions."""

    def __init__(self):
        self._lock = threading.RLock()
        self._clients = {}

    def connect(self, conn, peer, body):
        client_id, device_id, keepalive = _connect_identity(body)
        client = BrokerClient(client_id, device_id, peer, conn, keepalive=keepalive)
        with self._lock:
            # MQTT client IDs are unique; a reconnect replaces the old socket.
            previous = self._clients.get(client_id)
            if previous is not None:
                self._finish_receipts(previous, "device connection changed before acknowledgment")
            self._clients[client_id] = client
        return client

    def disconnect(self, client):
        with self._lock:
            self._finish_receipts(client, "device disconnected before acknowledgment")
            if self._clients.get(client.client_id) is client:
                del self._clients[client.client_id]

    @staticmethod
    def _finish_receipts(client, reason):
        for pending in client.pending_receipts.values():
            pending["reason"] = reason
            pending["event"].set()
        client.pending_receipts.clear()

    def acknowledge(self, client, packet_id):
        """Complete a receipt only for the connection and packet that own it."""
        with self._lock:
            if self._clients.get(client.client_id) is not client:
                return False
            pending = client.pending_receipts.pop(packet_id, None)
            if pending is None:
                return False
            client.active_packet_ids.discard(packet_id)
            pending["acknowledged"] = True
            pending["reason"] = "command acknowledged"
            pending["event"].set()
            return True

    def subscribe(self, client, body):
        if len(body) < 2:
            raise ValueError("truncated SUBSCRIBE packet")
        packet_id = body[:2]
        entries, i = [], 2
        while i < len(body):
            topic, i = _mqtt_string(body, i)
            if i >= len(body):
                raise ValueError("missing requested QoS")
            qos = body[i]
            i += 1
            if qos > 2:
                raise ValueError("invalid requested QoS")
            # This broker can deliver QoS 1, so requests for QoS 2 are
            # acknowledged at QoS 1 rather than claiming unsupported delivery.
            entries.append((topic, min(qos, 1)))
        if not entries:
            raise ValueError("SUBSCRIBE has no topic filters")
        with self._lock:
            if self._clients.get(client.client_id) is client:
                client.subscriptions.update(entries)
        return packet_id, [qos for _, qos in entries]

    def unsubscribe(self, client, body):
        if len(body) < 2:
            raise ValueError("truncated UNSUBSCRIBE packet")
        packet_id = body[:2]
        topics, i = [], 2
        while i < len(body):
            topic, i = _mqtt_string(body, i)
            topics.append(topic)
        if not topics:
            raise ValueError("UNSUBSCRIBE has no topic filters")
        with self._lock:
            if self._clients.get(client.client_id) is client:
                for topic in topics:
                    client.subscriptions.pop(topic, None)
        return packet_id

    def status(self):
        """Map recognized numeric device IDs to active MQTT status."""
        with self._lock:
            result = {}
            for client in self._clients.values():
                if client.device_id:
                    result[client.device_id] = {
                        "client_id": client.client_id,
                        "peer": client.peer,
                        "subscriptions": dict(client.subscriptions),
                    }
            return result

    def publish_to(self, device_id, topic, payload, expected_peer=None):
        """Send one QoS 0 publication to a device only if it subscribed to topic."""
        with self._lock:
            client = next((c for c in self._clients.values() if c.device_id == str(device_id)), None)
            if client is None:
                return False, "device is offline"
            if expected_peer is not None and client.peer != expected_peer:
                return False, "device connection changed before command delivery"
            if not any(_topic_matches(filt, topic) for filt in client.subscriptions):
                return False, "device is not subscribed to the command topic"
            try:
                # Keep the registry lock through sendall so an unsubscribe or
                # disconnect cannot race between the subscription check and send.
                client.send(_qos0_publish(topic, payload))
            except OSError:
                self.disconnect(client)
                return False, "device connection closed before command delivery"
            return True, "command sent"

    def publish_with_receipt(self, device_id, topic, payload, expected_peer=None, timeout=2.0):
        """Publish at the best granted QoS and optionally wait for PUBACK.

        A timeout means delivery is unknown: MQTT may have delivered the
        command even though its acknowledgment did not arrive. The broker does
        not automatically resend commands after a timeout or reconnect.
        """
        with self._lock:
            client = next((c for c in self._clients.values() if c.device_id == str(device_id)), None)
            if client is None:
                return False, False, "device is offline"
            if expected_peer is not None and client.peer != expected_peer:
                return False, False, "device connection changed before command delivery"
            qos = max((granted for filt, granted in client.subscriptions.items()
                       if _topic_matches(filt, topic)), default=-1)
            if qos < 0:
                return False, False, "device is not subscribed to the command topic"
            if qos == 0:
                try:
                    client.send(_qos0_publish(topic, payload))
                except OSError:
                    self.disconnect(client)
                    return False, False, "device connection closed before command delivery"
                return True, False, "command sent; subscriber granted QoS 0, so no receipt is available"
            if len(client.pending_receipts) >= MAX_PENDING_RECEIPTS:
                return False, False, "too many command receipts are pending"
            packet_id = self._allocate_packet_id(client)
            if packet_id is None:
                return False, False, "no unused MQTT packet identifiers remain on this connection"
            event = threading.Event()
            pending = {"event": event, "acknowledged": False, "reason": ""}
            client.pending_receipts[packet_id] = pending
            try:
                client.send(_qos1_publish(topic, payload, packet_id))
            except OSError:
                client.pending_receipts.pop(packet_id, None)
                self.disconnect(client)
                return False, False, "device connection closed before command delivery"

        # Never hold the registry lock while awaiting the device's PUBACK.
        if not event.wait(max(0, timeout)):
            with self._lock:
                # A concurrent disconnect or PUBACK may have completed it
                # just as the wait timed out.
                if client.pending_receipts.get(packet_id) is pending:
                    del client.pending_receipts[packet_id]
                    client.active_packet_ids.discard(packet_id)
                    client.retired_packet_ids.add(packet_id)
                    pending["reason"] = "acknowledgment timed out; command delivery is unknown"
                    return True, False, pending["reason"]
        return True, pending["acknowledged"], pending["reason"] or "device disconnected before acknowledgment"

    @staticmethod
    def _allocate_packet_id(client):
        # A timed-out identifier stays retired for this connection lifetime:
        # a delayed PUBACK must not confirm a later command. Acknowledged IDs
        # can be reused, as MQTT permits after PUBACK.
        if len(client.retired_packet_ids) + len(client.active_packet_ids) >= 65535:
            return None
        for _ in range(65535):
            packet_id = client.next_packet_id
            client.next_packet_id = packet_id % 65535 + 1
            if packet_id not in client.retired_packet_ids and packet_id not in client.active_packet_ids:
                client.active_packet_ids.add(packet_id)
                return packet_id
        return None


BROKER_REGISTRY = BrokerRegistry()


def recv_exact(conn, n):
    # recv loop -> exactly n bytes, or None on EOF
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return bytes(buf)


def read_packet(conn):
    # reads one control packet -> (byte0, body), or None on EOF
    head = recv_exact(conn, 1)
    if head is None:
        return None
    multiplier, length = 1, 0
    for _ in range(4):
        b = recv_exact(conn, 1)
        if b is None:
            return None
        length += (b[0] & 0x7F) * multiplier
        if not b[0] & 0x80:
            break
        multiplier *= 128
    else:
        raise ValueError("remaining length uses more than 4 bytes")
    body = recv_exact(conn, length) if length else b""
    if body is None:
        return None
    return head[0], body


def encode_remaining_length(n):
    # int -> MQTT remaining-length varint bytes
    out = bytearray()
    while True:
        digit = n % 128
        n //= 128
        out.append(digit | (0x80 if n else 0))
        if not n:
            return bytes(out)


def count_subscribe_topics(body):
    # SUBSCRIBE body (packet id, then filter + qos per topic) -> topic count
    count, i = 0, 2
    while i + 2 <= len(body):
        (tl,) = struct.unpack_from(">H", body, i)
        i += 2 + tl + 1
        count += 1
    return count


def handle_bundled(conn, peer, log, registry=BROKER_REGISTRY):
    # answers MQTT control packets until DISCONNECT, EOF, or keepalive expiry
    client = None
    while True:
        try:
            pkt = read_packet(conn)
        except socket.timeout:
            log.info("MQTT keepalive expired for %s", peer)
            pkt = None
        if pkt is None:
            if client is not None:
                registry.disconnect(client)
            return
        byte0, body = pkt
        ptype = byte0 >> 4
        if ptype == PKT_CONNECT:
            log.debug("CONNECT from %s", peer)
            client = registry.connect(conn, peer, body)
            conn.settimeout(_read_timeout_for_keepalive(client.keepalive))
            client.send(CONNACK_ACCEPTED)
        elif ptype == PKT_PINGREQ:
            log.debug("PINGREQ from %s", peer)
            (client.send if client else conn.sendall)(PINGRESP)
        elif ptype == PKT_PUBLISH:
            if byte0 & 0x06 == 0x02:
                # QoS1: packet id follows the topic name
                (tl,) = struct.unpack_from(">H", body, 0)
                (client.send if client else conn.sendall)(b"\x40\x02" + body[2 + tl:4 + tl])
        elif ptype == PKT_PUBACK:
            if client is not None and len(body) == 2:
                registry.acknowledge(client, struct.unpack(">H", body)[0])
        elif ptype == PKT_SUBSCRIBE:
            if client is None:
                raise ValueError("SUBSCRIBE before CONNECT")
            packet_id, granted_qos = registry.subscribe(client, body)
            suback = packet_id + bytes(granted_qos)
            client.send(bytes([0x90]) + encode_remaining_length(len(suback)) + suback)
        elif ptype == PKT_UNSUBSCRIBE:
            if client is None:
                raise ValueError("UNSUBSCRIBE before CONNECT")
            packet_id = registry.unsubscribe(client, body)
            client.send(bytes([0xB0, 0x02]) + packet_id)
        elif ptype == PKT_DISCONNECT:
            if client is not None:
                registry.disconnect(client)
            return


def _enable_keepalive(sock, idle=20, intvl=20, cnt=9):
    """Turn on TCP keepalive: probe to keep the connection warm and detect a genuinely-dead peer,
    but tolerate ~3 min of missed probes so a transient blip does not trigger a teardown
    (a server-side close can wedge the device until reboot)."""
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except OSError:
        return
    for opt_name, value in (("TCP_KEEPIDLE", idle), ("TCP_KEEPINTVL", intvl), ("TCP_KEEPCNT", cnt)):
        opt = getattr(socket, opt_name, None)
        if opt is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, opt, value)
            except OSError:
                pass


def close_both(a, b):
    # shutdown wakes a thread blocked in recv on the peer socket
    for s in (a, b):
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        s.close()


def pump(src, dst):
    # copies src -> dst until EOF or error, then closes both sockets
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        close_both(src, dst)


def handle_external(conn, upstream, log):
    # opens upstream socket and pumps bytes both ways
    up = socket.create_connection(upstream, timeout=10)
    up.settimeout(None)
    t = threading.Thread(target=pump, args=(up, conn), daemon=True)
    t.start()
    pump(conn, up)
    t.join()


def _maybe_wrap_tls(conn, tls_context, log, peer):
    """Accept either factory plaintext MQTT or normal-runtime TLS MQTT.

    The two client types share the firmware-configured MQTT port. A TLS
    ClientHello starts with record type 0x16; MQTT CONNECT starts with 0x10.
    The bounded peek prevents idle sockets from holding a worker forever.
    """
    if tls_context is None:
        return conn
    conn.settimeout(TLS_HANDSHAKE_TIMEOUT)
    first = conn.recv(1, socket.MSG_PEEK)
    if not first or first[0] != 0x16:
        conn.settimeout(None)
        return conn
    try:
        wrapped = tls_context.wrap_socket(conn, server_side=True)
    except (OSError, ssl.SSLError):
        log.exception("MQTT TLS handshake failed from %s", peer)
        raise
    wrapped.settimeout(None)
    try:
        log.info("MQTT TLS ok from %s cipher=%s", peer, wrapped.cipher())
    except (AttributeError, OSError, ssl.SSLError):
        pass
    return wrapped


def handle_client(conn, peer, mode, upstream, log, registry=BROKER_REGISTRY,
                  tls_context=None):
    # per-client entry point -> logs and swallows errors so serve() keeps running
    try:
        if mode == "bundled":
            conn = _maybe_wrap_tls(conn, tls_context, log, peer)
            handle_bundled(conn, peer, log, registry)
        else:
            handle_external(conn, upstream, log)
    except Exception:
        log.exception("client %s failed", peer)
    finally:
        conn.close()


def serve(bind, port, log, mode="bundled", upstream=None, registry=BROKER_REGISTRY,
          tls_context=None):
    # binds a TCP listener and handles clients forever (blocking)
    if mode not in ("bundled", "external"):
        raise ValueError("mode must be 'bundled' or 'external', got %r" % (mode,))
    if mode == "external" and upstream is None:
        raise ValueError("mode 'external' requires upstream=(host, port)")

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind, port))
    srv.listen(128)
    transport = "TLS/plaintext" if mode == "bundled" and tls_context else "plaintext"
    log.info("MQTT %s listener on %s:%d (%s)", mode, bind, port, transport)

    while True:
        try:
            conn, peer = srv.accept()
        except OSError:
            log.exception("accept failed")
            continue
        _enable_keepalive(conn)
        threading.Thread(
            target=handle_client,
            args=(conn, peer, mode, upstream, log, registry),
            kwargs={"tls_context": tls_context},
            daemon=True,
        ).start()
