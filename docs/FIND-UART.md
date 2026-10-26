# Finding the UART console (Awair Element)

The flasher needs the UART console (115200 8N1, no password). Some board revisions do not expose it
on a labeled header, so you locate it by combining the firmware's pin candidates with the
FCC board photos, then confirm with a probe.

## Device identity (confirmed)

- Awair **Element**, FCC ID **2AF65AWAIR0HD3E** ("AWAIR Rev3E", Bitfinder). The FCC Label
  exhibit is titled `Awair_Element_Silk_Spec_print`.
- MCU: STM32 with an **F2/F4 peripheral layout**.
- Radio module: Inventek **WBM family** (BCM4343 + STM32); UART pins are broken out on the
  module's castellations. Cross-reference the ISM4343-WBM spec to map an STM32 pin to a module pad.

## ANSWER: the UART is on the SSB-WBM-N12 module castellations

The only real processor on the board is the **SSB-WBM-N12** module (an Inventek "WBM"-family SiP:
STM32F4-class host MCU + BCM4343 wifi in one shield can). The board's other parts are a SPI flash
(U3) and sensor/display support — no separate host CPU. So the console UART exits on the **module's
edge castellation pins**, not on a board header. Probe the module edge.

Module pad map — PHYSICAL pad numbers (the dot-referenced 1–54 scheme; this is what the layout figure
and a real pin-1 dot use). An earlier draft said 20/21/22 — WRONG; that was the datasheet's simplified
AT-command pinout, not the physical pads. The physical pads:

| Physical pad | Signal | STM32 |
|---|---|---|
| **30** | **USART1 TX** → adapter RX (boot banner) | PA9 |
| **31** | **USART1 RX** → adapter TX (to type) | PA10 |
| 29, 34 | GND (flank the UART) | — |
| 32 / 33 | USART1 CTS / RTS | PA11 / PA12 |
| 45 / 46 | JTAG TDO / TRSTN | PB3 / PB4 |
| 35 / 37 / 38 | JTAG TMS / TCK / TDI | PA13 / PA14 / PA15 |
| 20 | BT_GPIO_3 (NOT uart) | — |
| 21 / 22 | SPI2 MISO / MOSI (NOT uart) | PB14 / PB15 |

Layout: **54 pads total** (44 perimeter 1–44 + 10 inner 45–54). **Pin-1 dot = top-right, by the antenna/RF
end.** Numbering runs CCW: top 1→13, left edge 14→23, bottom edge 24→35, right edge 36→44. So the UART
pads 30/31 sit on the **bottom long edge, just right of center**; pad 20 is on the left edge (unrelated).

Console = **USART1 (PA9 TX / PA10 RX), 115200 8N1, 3.3 V**. CAVEAT 1: it's an **LGA** — pads are on the
module underside, so 30/31 are NOT directly probeable; the UART reaches you only where the board routes
PA9/PA10 to a via/test point. CAVEAT 2: SSB-WBM-N12 may not match Inventek's numbering — treat pad numbers
as "what to trace to," confirm empirically.

## Console UART candidates — superseded by the module pinout above (kept for reference)

The console driver doesn't bind a fixed USART in the decompile, so four candidates remain.
Probe in this order; the right one prints the `Console Commands:` banner at boot.

| Priority | USART | TX | RX | Notes |
|---|---|---|---|---|
| 1 | USART2 (0x40004400) | PD5 | PD6 | also has CTS/RTS on PD3/PD4 — flow-control pins often mark the console |
| 2 | USART1 (0x40011000) | PA9 | PA10 | the classic STM32 default console (AF7 on F4) |
| 3 | USART6 (0x40011400) | PC6 | PC7 | — |
| 4 | USART3 (0x40004800) | PD8 | PC5 | PC5 isn't a standard USART3 RX on F4; low confidence |

(An unlabeled pin list at ELF 0x08066B70 — PD11, PA8, PD12/13, PC12, PD2, PC8–10, PB5 — had an
unknown role; not console pins as far as the decode showed.)

## Locate the pads

1. Confirm the board revision and FCC filing applicable to the hardware being serviced.
2. Open the applicable FCC filing and view its **Internal Photos** exhibit:
   - Landing page (all exhibits): https://fccid.io/2AF65AWAIR0HD3E
   - Label (board silk): https://fccid.io/2AF65AWAIR0HD3E/Label/Label-4457064
3. In the photos, find the WBM module (metal-can shield over the BCM4343) and the host STM32.
   UART test pads/castellations are usually a small group near the MCU or along the module edge.
   Match visible silkscreen or pad groupings against the candidate pins above.

## What the FCC board photos show (confirmed)

FCC internal photos were used to identify the board; owner-identifying photo files are not included. Findings:
- A documented board photo shows board silk **AWAIR-LITE-MAIN-V2.0** and radio module silk **SSB-WBM-N12**.
- **The 3-pad group `TP29` / `TP30` / `TP31`** — a vertical row of three gold test pads (bottom side,
  right of the display FPC `J2`): three *signals* (TX/RX + a third — a 2nd UART, VCC, or an SWD line).
  CONFIRMED on the board: **GND is NOT one of these three** — GND is the separate pad just **below**
  the trio; use that as your reference. These three appear **soldermask-tented** in the assembly view
  (normal for factory ICT pads; net is live underneath), so reaching them may need lifting a speck of mask.
- **Connector `J3`** — a 7-pin right-angle white JST beside the coin cell. CONFIRMED on the board to be
  an **inter-board connector, NOT the UART** — it goes to the big black Honeywell air-quality sensor
  (the module in internal-photos pages 12–13). Ruled out. (Consistent with R73/R74 + FB8 ferrite = power/signal to the sensor.)
- Can't assign TX/RX/GND pin numbers from the photos — the traces run on inner layers. Identify on the
  bench (see below). If the console is only on the tented TP29–31, lift the mask there (hobby knife /
  fiberglass pen; copper is live underneath) and tack on fine wires.
- Other labeled test points nearby: TP18, TP25, TP26, TP28, plus TF1 by J3 — fallbacks if the above
  don't carry the console.
- `J2` is a black FPC/ZIF (display flex) — **not** UART. `J1` (top side, 6-pin white FPC near SW3) — unlikely (flex).

To confirm, buzz continuity from the candidate pads to the MCU USART pins (PD5/PD6 first, then PA9/PA10),
or just probe for the boot banner (below).

## Confirm with a probe

4. Identify the pins (candidates: TP29/30/31 trio; J3; or MCU USART pins). Same method for any group:
   a. **GND** — for the TP29/30/31 trio, GND is the separate pad just BELOW the row (confirmed on the
      board), not one of the three. For other groups, continuity-beep each candidate to the coin-cell
      negative / a shield can; the pad that beeps is GND.
   b. **3V3 (avoid)** — power on; measure each remaining pad to GND. A steady ~3.3 V pad is VCC.
      Leave it unconnected; the board self-powers over USB-C.
   c. **TX** — 3.3 V USB-UART adapter at **115200 8N1**, adapter RX on a candidate + GND tied;
      power-cycle and watch for the `Console Commands:` banner. The pad that streams it is device TX.
   d. **RX** — the remaining signal pad → adapter TX. Cross TX/RX. Connect only GND + TX↔RX.
   Order to try: TP29–31 (best candidate; tented — scrape to bright copper first; GND = the pad just
   below the trio). J3 is ruled out (inter-board connector). If TP29–31 give no banner, continuity-map
   the MCU USART pins (PD5/PD6 USART2 first, then PA9/PA10 USART1) to whichever test point carries them,
   or probe the MCU pin directly.

   Reading ~260 mV on tented pads with a DMM is a non-contact float artifact, not a real level — scrape
   to bare copper before trusting any voltage.
5. Once you see the banner on a TX pad, wire TX↔RX crossed (device TX → adapter RX, device RX →
   adapter TX) and GND↔GND, and you have the console. Then run `docs/VALIDATION-RUNBOOK.md` step 3.

Safety: the MCU is 3.3 V logic — do not drive 5 V into any pin. Find GND first (continuity to a
shield/known ground) before probing.

## Sources
- FCC filing: https://fccid.io/2AF65AWAIR0HD3E
- Inventek ISM4343-WBM-L151 functional spec (module UART pin reference):
  https://www.inventeksys.com/wp-content/uploads/ISM4343-WBM-L151-Functional_Specification.pdf

## Connection checklist

For the documented board layout, the UART signal candidates are PA9/PA10 on the module connection. Verify the applicable board revision and trace before wiring; connector and test-point assignments can differ. Connect ground first, then device TX to adapter RX and device RX to adapter TX. Use 3.3 V logic and 115200 8N1. The console setup procedure is in `docs/VALIDATION-RUNBOOK.md`.
