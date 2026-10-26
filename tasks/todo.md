# Development status and follow-up

## Current status

- The admin UI supports per-device settings and reports MQTT delivery receipts. A broker acknowledgement confirms delivery to the broker, not that firmware applied a command. Confirm readback on compatible hardware before treating settings as applied.
- The firmware and server support the local device API, time service, MQTT connectivity, and OTA workflows described in `tasks/interfaces.md`, `docs/mqtt-api.md`, and `docs/HARDWARE-VALIDATION.md`.
- The Android BLE provisioning scaffold and protocol notes are in `provisioner-android/` and `docs/`. Hardware behavior that remains unverified is called out in the validation checklist.

## Follow-up

- [ ] Validate settings readback and remaining hardware-dependent behavior against `docs/HARDWARE-VALIDATION.md`.
- [ ] Consider an opt-in, one-time Wi-Fi change action for a selected device. Shared OTA images must not contain Wi-Fi credentials. Evaluate a direct configuration command versus a device-specific migration image; keep any credential-bearing artifact private, target-scoped, short-lived, and separate from shared images. Preserve a recovery path if migration fails.
- [ ] Complete BLE provisioning validation, especially server-host configuration and disconnect behavior, before enabling any related firmware patch by default.
- [ ] Keep documentation aligned with the current implementation and distinguish static analysis from hardware-confirmed behavior.

## Historical technical findings retained elsewhere

Detailed protocol contracts and firmware patch offsets are maintained in `tasks/interfaces.md`, `tasks/wifi-ota-spec.md`, `docs/research.md`, and `docs/mqtt-api.md`. Superseded implementation chronology and collaboration notes were removed.
