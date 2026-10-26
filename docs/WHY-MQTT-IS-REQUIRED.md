# MQTT connection handling on an isolated network

**Short version:** stock firmware can reset after repeated MQTT connection failures. The current
patch bypasses the empty-token MQTT startup guard and changes the connection-loss threshold to retry
every 30 seconds rather than take the automatic ~90-second reset path. The retry counter remains
bounded to 0..254. Intentional reboot paths are unchanged. A local broker is still useful for MQTT
telemetry and authenticated admin-triggered updates.

This was the stock-firmware failure seen when the device was cut off from Awair's cloud
(`messaging.awair.is`) and no local broker answered.

## The mechanism (firmware 1.4.1, verified from the binary)

A background task, the **Connection Monitor** (`fn 0x801c680`), decides whether
the device is "connected." It does **not** ping a server to decide this. It
reads one byte of RAM (`0x20002868`) that holds the current MQTT-connected
state, set by the MQTT client when a broker accepts its connection.

The stock failure loop:

```
every check (60 s, or 2 h when a config byte is set):
  read MQTT-connected byte
  connected   -> failure counter = 0
  not connected:
      counter++        log "Connection Loss, Probe Failure n/3"
      n <= 2  -> sleep 30 s, retry
  n == 3  -> write magic 0x4545 to a backup word, RESET the device
```

The current patch retains the counter bounds (0..254) but changes the repeated-failure branch to
keep retrying after 30 seconds rather than take this automatic reset path. The intentional reboot
command and OTA reboot behavior are not changed. Verify the retry behavior on hardware.

## Why "just block the cloud" is not enough

The local time and air-data paths are separate from MQTT. With the patch, a missing broker no longer
causes the automatic connection-loss reset, but MQTT-dependent telemetry and targeted commands still
need a broker.

`messaging.awair.is` is the stock broker. Firewalling it off, or moving the
device to a VLAN with no internet, removes the stock broker. The patched image
continues retrying rather than taking the stock automatic reset path.

## What the local broker provides

Home Assistant reads air readings straight from the device's own local HTTP API
(port 80). The bundled broker accepts MQTT connections, keeps them alive, and
supports the targeted admin update flow. Its minimum behavior is:

- Accept the device's MQTT `CONNECT` and reply `CONNACK` = accepted
  (bytes `20 02 00 00`).
- Answer `PINGREQ` with `PINGRESP` within the 60 s keepalive.
- Accept and discard any `PUBLISH` / `SUBSCRIBE`.

In **factory mode** (the mode this project puts the device in), the MQTT client
switches to the factory MQTT host (set over the UART console) over **plain TCP on
`AWAIR_MQTT_PORT` (default 1883)**. Normal mode uses TLS MQTT on the same configured port; the
patcher rewrites stock 8883 to that value. Factory OTA uses plain HTTP :8080; normal OTA uses
HTTPS :8443. The Docker MQTT listener accepts both MQTT transports on one port.

## One limitation worth knowing

A separate, on-demand "connection test" (triggered by the phone app over
Bluetooth, not part of steady-state operation) probes **hard-coded IP
addresses**, not hostnames. Firmware patching cannot redirect those, since
there is no hostname string to rewrite — only LAN-level IP routing could. This
does not affect the UART-based setup or normal running; it only matters if you
rely on the app's in-setup connectivity check.
