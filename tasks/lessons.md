# Engineering notes

## Firmware patch verification

- Verify each patch's expected bytes and file offsets against the exact supported firmware image before applying it. Convert virtual addresses to file offsets carefully, and test preconditions and resulting bytes.
- Firmware string inventories may be incomplete. When a string or function is absent from an extracted index, inspect the source image and relevant disassembly.
- Keep firmware changes and their verification reproducible; record technical assumptions and unresolved hardware behavior in the interface specification or validation checklist.

## Process and capture hygiene

- Stop only processes started for the current operation, using their exact process identifiers. Avoid broad process-name termination on shared development hosts.
- Keep captures and device configuration outside published source. Store only the minimum sanitized protocol evidence needed to support a finding.
