# Negative results: two widely-circulated "A12+ bypass" claims

These are the two projects most often pointed to when someone asks about bypassing Activation Lock on A12 and later. Both were read at source level. Neither does what its headline says.

---

## 1. `JGoyd/A16-FuseBypass`

**Claim.** "A critical vulnerability in Apple's A16 Bionic chip, where debug logic is executed on production-fused devices (`dev-fused=0`, `debug=0x0`). Logs show SecureROM and co-processor debug paths active without jailbreak or user tampering."

**Repository state at time of writing:** 18 stars, one commit (2025-09-07), 53 KB total, **README only — no code, no PoC, no dumps**. Several near-identical clones under different accounts.

### The four cited log strings

| Cited as evidence | What it actually is |
|---|---|
| `corecaptureIsDebuggable` → "debug privilege granted" | CoreCapture is the **wireless log collection subsystem**. The flag means "this process may be captured by CoreCapture". A logging permission, not a debug privilege. |
| `PRRose::_triggerLogCollection` → "unsolicited firmware logging" | "Rose" is the RTKit co-processor. This function **triggers log collection**. Normal diagnostics. |
| `setConfigParameters: debugLevelParam` → "debug params injected into co-processors" | Sets a **log level** parameter on a co-processor. |
| `aophapticdebug` / `DSP Debug1` → "HAL debug interfaces active" | AOP haptic tuning interface and DSP debug channel. **Factory tuning channels retained in production firmware.** |

All four sit at the "log level / diagnostic collection" layer. None of them demonstrates that SecureROM has granted debug privileges.

### What would actually demonstrate the claim

- Booting an unsigned image, or
- Attaching JTAG and reading/writing memory successfully.

The repository provides neither — the "validation steps" amount to "look at logs", which is circular: seeing log text is not evidence of a debug capability.

### On our device

`ProductionSOC = true`. 25 seconds of syslog (~1050 lines) on a device sitting at the Hello screen produced **zero hits** for all ten of the above strings. (Caveat: the device is unactivated, so many subsystems are not running; the sample is narrow.)

### Even if true, it would not unlock anything

Debug introspection grants **reading** (memory, registers, fault-injection research). It does not grant:

- filesystem writes → cannot patch `mobileactivationd`
- signing capability → cannot forge an activation record
- a SEP-attested key → cannot satisfy the activation record's key binding

The repository's own wording is `expanded attack surface` and `potential vectors`. An expanded attack surface is not a working bypass.

---

## 2. `tr4m0ryp/tr4mpass` — "Path B (session)"

**Claim.** Supports iPhone 5s through 15 Pro Max, iOS 12 through 26.1. Devices from A12 onward use **"Path B (session)"**, documented as:

```
DFU Mode -> identity manipulation -> signal detection
         -> session handshake -> activation record -> cleanup -> verify
```

### What `src/bypass/path_b_identity.c` actually does

The file's own header:

```c
/*
 * path_b_identity.c -- DFU identity manipulation for A12+ devices.
 * Modifies the device serial string descriptor in DFU mode to append
 * the PWND:[checkm8] marker via USB control transfers.
 * V1 uses correct transfer structure; exact SRAM write offsets are TODO (hardware testing).
 */
#define PWND_MARKER  " PWND:[checkm8]"
```

The core action:

```c
snprintf(modified, sizeof(modified), "%s%s", current, PWND_MARKER);
irecv_setenv(client, "serial-number", modified);
```

It appends the literal string `" PWND:[checkm8]"` to the serial number and writes it as an iBoot environment variable in recovery mode.

### Three independent reasons this cannot work

1. **The marker is meaningless here.** `PWND:[checkm8]` is what *tools* check to know a device was pwned via checkm8. checkm8 does not apply to A12 or later, and `mobileactivationd` does not read that marker.
2. **Wrong channel.** `lockdownd` / `mobileactivationd` obtain the serial number from the **DeviceTree / syscfg**, not from an iBoot environment variable. An env var also does not survive a reboot.
3. **The author says so.** The code comment states: `Apple's A12+ BootROM rejects SET_DESCRIPTOR with LIBUSB_ERROR_PIPE`. The `irecv_setenv` route is a workaround for that rejection, and it writes to a variable the activation stack does not consult.

### What the real session flow returns

Implementing the documented session flow independently (see the main README, layer 3) produces:

```
POST drmHandshake          -> 200, ~1.3 KB
CreateTunnel1ActivationInfoRequest -> ok
POST deviceActivation      -> 200, ~44 KB, application/x-buddyml
                              contains the "Activation Lock" page
```

The session flow's real terminus is Apple returning the Activation Lock page. There is no "session-level activation metadata injection" step that skips the activation screen.

### Self-referencing citation chain

`tr4mpass`'s README cites `VU#346053` ("Apple's activation server accepts unsigned XML") pointing at `JGoyd/iOS-Activation-Flaw` — **the same author as `A16-FuseBypass` in section 1**. The two projects cite each other, forming a self-supporting evidence chain.

Its own `26.3-vulnerability.md` states: *"This is not implemented yet."*

---

## Summary

| Project | Headline claim | Source-level reality |
|---|---|---|
| `A16-FuseBypass` | A16 debug path active on production silicon | Ordinary log-level strings; no PoC |
| `tr4mpass` Path B | Session activation on A12–A17 | Appends `" PWND:[checkm8]"` to the serial via iBoot env |

Neither constitutes a working bypass on A12 or later, and neither addresses the baseband activation ticket that actually blocks the flow on iOS 27.
