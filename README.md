# iOS 27 Activation Protocol Notes

Field notes from reverse-engineering the iOS activation flow on an **A16 / iOS 27.2.1** device that is stuck on the Hello screen with Find My Activation Lock.

**What this repository is:** a validation-layer map of `mobileactivationd` on iOS 27, one genuinely useful finding (how to obtain the device's own `ActivationRandomness` without burning the single submission attempt), and honest write-ups of what does **not** work — including two widely-circulated "A12+ bypass" projects whose public claims do not survive reading their source code.

**What this repository is not:** a bypass tool. No method described here unlocks a device. The final validation layer requires an Apple-signed baseband activation ticket and was not broken.

---

## TL;DR

| # | Validation layer | Result |
|---|---|---|
| 1 | lockdown service gate (only 5 commands exposed) | bypassed |
| 2 | `Options` dict / `SkipActivationRandomnessCheck` gate | bypassed |
| 3 | `ActivationRandomness` comparison | **solved** — zero-burn extraction from `ActivationInfoXML` |
| 4 | certificate chain / factory certificates | passed (self-signed RSA-2048 accepted) |
| 5 | activation record structure | solved — `AccountToken` + `AccountTokenXML` + signature |
| 6 | IMEI/MEID → baseband activation ticket (V2) | **blocked** — Apple signature |

Five of six layers are protocol-understanding problems and were solved. The sixth is a signature problem and cannot be solved locally.

---

## Environment

| Item | Value |
|---|---|
| Device | iPhone 14 Pro Max (`iPhone15,3`, `D74AP`, board id `0x0E`) |
| SoC | A16 Bionic (`t8120`, ChipID `33056` = `0x8120`) |
| OS | iOS 27.2.1, build `24B156` |
| Region | CH/A |
| State | `ActivationState = Unactivated`, `BrickState = true`, Find My lock (`fm-locktype = 2`) |
| Host tooling | `pymobiledevice3` 11.67.2, Apple Mobile Device Service 20.0.1.47, Python 3.13 |

All device identifiers in this repository are replaced with placeholders such as `<UDID>`, `<SERIAL>`, `<IMEI>`.

---

## Layer 1 — lockdown service surface

On a device in `Unactivated` state, lockdown exposes only 8 services:

```
com.apple.mobileactivationd          available
com.apple.afc                        available   (restricted to /var/mobile/Media)
com.apple.mobile.heartbeat           available
com.apple.mobile.diagnostics_relay   available
com.apple.pcapd                      available
com.apple.syslog_relay               available
com.apple.crashreportmover           available
com.apple.crashreportcopymobile      available
```

Notably **refused**: `installation_proxy`, `springboardservices`, `mobilebackup2`, `mobilesync`, `mobilegestalt`, `afc2`, `file_relay`, `cache_delete`.

`installation_proxy` being refused is the structural blocker for every sandbox-escape based tool (KAMUI, WQFiles, `gestalt_hax`) — they are IPAs, and you cannot install an IPA on a device that has not finished Setup.

`mobileactivationd` accepts only five commands:

```
GetActivationStateRequest            -> {'Value': 'Unactivated'}
CreateTunnel1SessionInfoRequest      -> {CollectionBlob, HandshakeRequestMessage, UniqueDeviceID}
CreateTunnel1ActivationInfoRequest   -> activation-info (the important one)
HandleActivationInfoRequest          -> enters record validation
HandleActivationInfoWithSessionRequest
DeactivateRequest
```

Nine other plausible names (`GetActivationRandomnessRequest`, `GetUCRTRequest`, `IsHactivatedRequest`, `GetTicketRequest`, …) all return `Received unknown command`.

`syslog_relay` confirms requests reach the core:

```
mobileactivationd(MobileSystemServices): MA: -[MobileActivationDaemon
  handleActivationInfo:withCompletionBlock:]: Activation (legacy) requested by pymobiledevice3
```

## Layer 2 — the `Options` dict

`HandleActivationInfoRequest` accepts an `Options` dictionary. Two keys change the validation path:

```python
Options = {
    "SkipActivationRandomnessCheck": True,
    "UseEnhancedValidation": False,
}
```

Without it: `Code=-1 "Invalid activation nonce."`
With it: `Code=-2 "Failed to validate activation record with factory certificates."`

This confirms that the `mobileactivationd` research published for iOS 26.5 (see [ncxcy/iOS-26.5-mobileactivationd-vulns](https://github.com/ncxcy/iOS-26.5-mobileactivationd-vulns)) still holds on iOS 27.2.1, and that the parameter is named `Options`.

## Layer 3 — `ActivationRandomness` (the useful finding)

### The problem

The activation record must carry an `ActivationRandomness` value matching what the daemon expects. A naive guess fails, and **each session allows exactly one submission** — a probe burns that attempt.

### The solution: the device hands you the nonce

`CreateTunnel1ActivationInfoRequest` returns a `Value` dict with seven fields:

```
ActivationInfoXML      <- the plist actually sent to Apple
FairPlayCertChain      (~2.8 KB)
FairPlaySignature
RKCertification        (~1.3 KB)
RKSignature
serverKP
signActRequest         (16 B)
```

Deep-walking `ActivationInfoXML` (37 scalar fields) yields exactly one UUID:

```
ActivationRequestInfo.ActivationRandomness = <UUID>
```

Full protocol flow:

```
device  CreateTunnel1SessionInfoRequest
          -> generates ActivationRandomness + CollectionBlob
host    POST CollectionBlob to https://albert.apple.com/deviceservices/drmHandshake
          -> 200, ~1.3 KB
device  CreateTunnel1ActivationInfoRequest(handshake response)
          -> activation-info containing ActivationRandomness
host    POST activation-info to /deviceservices/deviceActivation
          -> 200, ~44 KB, application/x-buddyml  (the "Activation Lock" page)
```

**The nonce is generated by the device and handed to the host in cleartext to be forwarded to Apple.** So the host can read it inside the same session and place it directly in the record — no guessing, no bypass.

Result: the record passes the randomness comparison on the first attempt, zero burn.

### Note on the error-message oracle

Before the above was understood, the daemon's error leaked the expected value:

```
"Invalid Randomness (actual, expected): (null), 8F3C...-...."
```

That is a two-step oracle, but it consumes the single per-session attempt. Useful for research, not for exploitation. The zero-burn extraction above supersedes it.

## Layer 4 — certificates

Early attempts used an EC P-256 self-signed certificate. `trustd` logs showed:

```
trustd[129] <Error>: SecKeyVerifySignature failed: Code=-67808
                     "RSA signature verification failed, no match"
trustd[129] <Notice>: cert[0]: MissingIntermediate =(leaf)[force]> 0
```

Switch to **RSA-2048 + PKCS#1 v1.5 SHA-256** and the signature error disappears.

With `UseEnhancedValidation: False` the chain is not validated (`SecCertificateCopyKey` path), so a self-signed certificate is accepted — the device's own certificate material (`DeviceCertRequest`, `UIKCertification`, `FairPlayCertChain`, `RKCertification`, all available in the activation-info) reaches exactly the same next error as a self-signed one.

**Certificates are not the bottleneck.**

## Layer 5 — record structure

The correct minimal record was derived from the error ladder (each failure names the next missing piece):

| Submitted shape | Error |
|---|---|
| `AccountToken` (bytes) only | `Invalid IMEI/MEID.` |
| nested `iphone-activation` → `activation-record` | `Activation record is missing the account token XML.` |
| `AccountTokenXML` alone | `Activation record is missing the account token XML.` |
| `AccountToken` as dict | `Activation record is missing the account token XML.` |
| **`AccountToken` (bytes) + `AccountTokenXML` (XML text)** | **`Invalid IMEI/MEID.`** ← structure accepted |

```python
record = {
    "AccountToken":          plistlib.dumps(token_dict),                # binary plist
    "AccountTokenXML":       plistlib.dumps(token_dict, fmt=FMT_XML),   # XML text
    "AccountTokenSignature": rsa_pkcs1v15_sha256(plistlib.dumps(token_dict)),
    "DeviceCertificate":     cert_der,
    "SerialNumber":          "<SERIAL>",
    "UniqueDeviceID":        "<UDID>",
    "LDActivationVersion":   2,
    "ActivationRandomness":  activation_info["ActivationRequestInfo"]["ActivationRandomness"],
}

Options = {"SkipActivationRandomnessCheck": True,
           "UseEnhancedValidation": False,
           "UseFactoryCertificates": True}
```

## Layer 6 — IMEI/MEID, the actual wall

The record now reaches:

```
Code=-2 "Failed to validate activation record with factory certificates."
  -> Code=-1 "Invalid IMEI/MEID."
```

Ten variants were tested — string / int / bytes, top-level / inside `AccountToken` / both, plus `IMEI2`, `InternationalMobileEquipmentIdentity`, placeholder `MEID`, a full copy of `BasebandRequestInfo`, and `BasebandActivationTicket` placeholders. **Every one returns `Invalid IMEI/MEID.`**

The real cause, from `ActivationInfoXML`:

```
BasebandRequestInfo.ActivationRequiresActivationTicket = True
BasebandRequestInfo.BasebandActivationTicketVersion    = V2
BasebandRequestInfo.BasebandMasterKeyHash              = <48 bytes>
BasebandRequestInfo.BasebandChipID                     = <id>
```

The device requires a **baseband activation ticket (V2)**, which Apple issues together with the real activation record. It is not a field you can fill in.

### Things that were tried and do not help

- **Inserting a SIM.** Baseband state changes a lot (`SIMStatus` → `Ready`, `ServiceProvisioningState` → `True`, ICCID/IMSI/phone number appear) but `ActivationRequiresActivationTicket` stays `True` and the error stays `Invalid IMEI/MEID.`
- **Declaring no baseband in the record.** `HasBaseband=False`, `TelephonyCapability=False`, empty `BasebandRequestInfo`, all with and without `SkipCertValidation` — seven variants, same error. The daemon reads real baseband state from the device, not from the record.
- **Local ticket sources.** `BasebandTicket` / `BasebandActivationTicket` are absent from lockdown, `diagnostics_relay` exposes nothing ticket-related, and the activation-info contains only `BasebandRequestInfo` (what is required), never the ticket (what Apple returns).

---

## Why other published approaches do not apply here

### `checkm8` family
A5–A11 only. The relevant check lives in the **userland daemon** `mobileactivationd`, so patching it needs rootfs write — which those tools obtain by taking over the boot chain. No A16 entry point exists.

### "Session activation" / "Path B" tools
Covered in detail in [`docs/negative-results.md`](docs/negative-results.md). Short version: `tr4mpass`'s A12+ path appends the literal string `" PWND:[checkm8]"` to the serial number via `irecv_setenv` in recovery mode. That marker is a checkm8 artifact, the iBoot `serial-number` env var is not what `lockdownd` reads, and the author's own comment notes that A12+ BootROM rejects the `SET_DESCRIPTOR` that would be needed. It is not a session-metadata injection.

### "A16 debug path is active" claims
Covered in [`docs/negative-results.md`](docs/negative-results.md). The cited evidence is ordinary CoreCapture / AOP / DSP **log level** strings. Even if debug introspection were available on production-fused silicon it would grant reading, not filesystem writes and not signing.

### Network interception (fake 200 OK)
Strictly weaker than what was done here: injecting record bytes directly into the daemon's XPC interface is more control than MITM, and it still fails at layer 6. Additionally, trusting a host CA requires installing a profile, which requires an activated system.

### Baseband removal
This is how A12/A13 "no-signal bypass" works — rename/remove Preboot baseband files so the IMEI check never triggers. It requires rootfs write, which requires the jailbreak entry point that A16 lacks. The record cannot fake it (verified above).

---

## Repository layout

```
README.md                     this file
README.zh-CN.md               Chinese version
docs/validation-layers.md     full six-layer reference (errors, keys, matrices)
docs/negative-results.md      source-level review of two "A12+ bypass" claims
scripts/lib/activation.py     shared helpers: session flow, certs, record builder
scripts/probe_activation_layers.py   walk all six layers in one run
scripts/service_surface.py    layer 1: enumerate services and commands
scripts/extract_randomness.py layer 3: zero-burn randomness extraction
scripts/record_matrix.py      layers 4-6: cert / structure / IMEI / baseband matrices
scripts/session_oracle.py     layer 3: the superseded error-message oracle
```

## Reproduction

Device identity is read from the environment, so nothing is hard-coded:

```bash
pip install pymobiledevice3 cryptography requests

export TARGET_UDID=...      # lockdown UDID
export TARGET_SERIAL=...    # serial number
export TARGET_IMEI=...      # optional, only for the IMEI matrix

python scripts/probe_activation_layers.py        # whole walkthrough
python scripts/service_surface.py                # layer 1 only
python scripts/extract_randomness.py             # layer 3, the useful one
python scripts/record_matrix.py all              # layers 4-6 matrices
python scripts/session_oracle.py                 # oracle, for comparison
```

The scripts only use the five commands `mobileactivationd` exposes in the `Unactivated` state. They do not modify device state; the device stays `Unactivated` throughout.

`record_matrix.py` opens a fresh session per case, because layer 3 permits exactly one submission per session. Running the full matrix therefore performs roughly twenty session handshakes against `albert.apple.com`.

---

## License

MIT. Research notes only.
