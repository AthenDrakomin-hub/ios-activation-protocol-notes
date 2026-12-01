# Validation layers reference

Complete reference for the six layers that stand between `Unactivated` and the home screen on an A16 / iOS 27.2.1 device. Every error string below is copied verbatim from a live device.

For the narrative version see the [main README](../README.md).

---

## Layer map

| # | Layer | Location | Barrier type | Status |
|---|---|---|---|---|
| 1 | Service surface | `lockdownd` service registry | exposure policy | reachable |
| 2 | `Options` gate | `handleActivationInfo:withCompletionBlock:` | logic flag | bypassed |
| 3 | `ActivationRandomness` | `verify_activation_record` | per-session value | **solved** |
| 4 | Certificate chain | `verify_activation_record_certificates` → `trustd` | key algorithm + trust anchor | passed |
| 5 | Record structure | `load_and_validate_activation_record` | schema | solved |
| 6 | Baseband ticket | `verify_activation_record` (IMEI/MEID) | Apple signature | **blocked** |

---

## Layer 1 — service surface

### Available in `Unactivated` state

```
com.apple.mobileactivationd          activation protocol
com.apple.afc                        /var/mobile/Media only
com.apple.mobile.heartbeat
com.apple.mobile.diagnostics_relay
com.apple.pcapd
com.apple.syslog_relay
com.apple.crashreportmover
com.apple.crashreportcopymobile
```

### Refused

```
com.apple.mobile.installation_proxy   <<< structural blocker for every IPA-based tool
com.apple.springboardservices
com.apple.mobilebackup2
com.apple.mobilesync
com.apple.mobilegestalt
com.apple.afc2
com.apple.file_relay
com.apple.cache_delete
com.apple.mobile.assertion_agent
com.apple.mobile.MobileStorageMounter
com.apple.mobile.software_update
com.apple.MobileInternetSharing
```

`installation_proxy` being refused is why container-escape tooling (KAMUI, WQFiles, `gestalt_hax`) cannot be used: those are IPAs, and an IPA cannot be installed before Setup completes.

### `mobileactivationd` command set

| Command | Response |
|---|---|
| `GetActivationStateRequest` | `{'Value': 'Unactivated'}` |
| `CreateTunnel1SessionInfoRequest` | `{CollectionBlob, HandshakeRequestMessage, UniqueDeviceID}` |
| `CreateTunnel1ActivationInfoRequest` | activation-info, 7 fields |
| `HandleActivationInfoRequest` | enters record validation |
| `HandleActivationInfoWithSessionRequest` | requires `Value` = server XML |
| `DeactivateRequest` | — |

Unknown-command probes, all returning `Received unknown command`:

```
GetActivationRandomnessRequest   GetRandomnessRequest      GetNonceRequest
GetUCRTRequest                   GetActivationTicketRequest GetBasebandTicketRequest
GetBasebandInfoRequest           GetActivationInfoRequest   GetDeviceInfoRequest
GetDeviceConfigurationRequest    GetActivationLockStatusRequest
IsHactivationEnabledRequest       GetHactivationStateRequest
RequestUCRTRequest               GetFairPlayInfoRequest     GetAccountTokenRequest
GetTicketRequest                 GetActivationRecordRequest IsActivatedRequest
SkipActivationRequest            SetActivationStateRequest  ActivateRequest
UseHactivationRequest            EnableHactivationRequest   GetHactivationRequest
GetBrickStateRequest
```

### Lockdown keys that do not exist on this build

```
ActivationRandomness              ActivationInfo            ActivationStateAcknowledged
UCRT                             UCRTAsset                 ActivationLockStatus
DeviceSupportsActivationRandomness                          FusingStatus
BasebandTicket                   BasebandActivationTicket  BasebandChipID
```

`ActivationRandomness` used to be a readable lockdown key; on iOS 27 it is not. That is precisely why layer 3 needed a new method.

### syslog confirmation

```
mobileactivationd(MobileSystemServices): MA: -[MobileActivationDaemon
  handleActivationInfo:withCompletionBlock:]: Activation (legacy) requested by <client>
```

The daemon names the calling process, which is a useful signal that a request reached the core rather than bouncing off the service layer.

---

## Layer 2 — the `Options` dict

```python
Options = {
    "SkipActivationRandomnessCheck": True,
    "UseEnhancedValidation":   False,
    "UseFactoryCertificates":  True,
}
```

Observed effect of each key:

| Configuration | Raw error |
|---|---|
| no `Options` | `Code=-1 "Invalid activation nonce."` |
| only `SkipActivationRandomnessCheck` | `Code=-1 "Invalid activation nonce."` |
| `SkipActivationRandomnessCheck` + `UseEnhancedValidation` | `Code=-2 "Failed to validate activation record with factory certificates."` |
| the above + `UseFactoryCertificates` | same |

Keys that had no observable effect: `AllowTestRoots`, `SkipCertValidation`.

Only the first submission per session reaches the layer-3 comparison. A second submission in the same session falls back to `Invalid activation nonce`. That single-shot property is what makes layer 3's zero-burn extraction necessary.

---

## Layer 3 — `ActivationRandomness`

### Where the value comes from

`CreateTunnel1ActivationInfoRequest` returns:

| Field | Size | Notes |
|---|---|---|
| `ActivationInfoXML` | ~12 KB | the plist actually POSTed to Apple |
| `FairPlayCertChain` | ~2.8 KB | DER |
| `FairPlaySignature` | 128 B | ECDSA |
| `RKCertification` | ~1.3 KB | DER, embeds the same 32-byte device value as `scrt-part1` |
| `RKSignature` | 68 B | ECDSA |
| `serverKP` | 32 B | — |
| `signActRequest` | 16 B | — |

`ActivationInfoXML` expands to 37 scalar fields. Exactly one is a UUID:

```
ActivationRequestInfo.ActivationRandomness = <UUID>
```

Other fields present, for reference (values redacted):

```
ActivationRequestInfo.ActivationState            = Unactivated
ActivationRequestInfo.FMiPAccountExists          = False
BasebandRequestInfo.ActivationRequiresActivationTicket = True
BasebandRequestInfo.BasebandActivationTicketVersion    = V2
BasebandRequestInfo.BasebandChipID
BasebandRequestInfo.BasebandMasterKeyHash
BasebandRequestInfo.BasebandSerialNumber         (4 B)
BasebandRequestInfo.InternationalMobileEquipmentIdentity
BasebandRequestInfo.InternationalMobileEquipmentIdentity2
BasebandRequestInfo.SIMStatus
BasebandRequestInfo.SupportsPostponement         = True
BasebandRequestInfo.kCTPostponementInfoServiceProvisioningState
DeviceID.SerialNumber / DeviceID.UniqueDeviceID
DeviceInfo.BuildVersion / DeviceClass / DeviceVariant / ModelNumber
DeviceInfo.OSType / ProductType / ProductVersion
DeviceInfo.RegionCode / RegionInfo / RegulatoryModelNumber
DeviceInfo.SigningFuse = True
DeviceInfo.UniqueChipID
DeviceCertRequest                                (696 B PEM, non-standard X.509)
UIKCertification.UIKCertification                (~10.5 KB DER)
UIKCertification.ChipID / BoardId / WifiAddress / BluetoothAddress / EthernetMacAddress
SoftwareUpdateRequestInfo.Enabled = True
RegulatoryImages.DeviceVariant
```

### Protocol flow

```
 1  CreateTunnel1SessionInfoRequest
      └─ device generates ActivationRandomness, returns CollectionBlob + HandshakeRequestMessage
 2  POST plist(Value) → https://albert.apple.com/deviceservices/drmHandshake
      └─ 200, ~1.3 KB
 3  CreateTunnel1ActivationInfoRequest(handshake response)
      └─ returns activation-info containing ActivationRandomness
 4  POST {"activation-info": plist(info)} → /deviceservices/deviceActivation
      └─ 200, ~44 KB, application/x-buddyml  ("Activation Lock" page)
```

Step 2 uses `plistlib.dumps(value)` where `value` is the **whole `Value` dict**, not just `CollectionBlob`. Passing only `CollectionBlob` yields HTTP 400 with a zero-length body.

### Result

Record with `ActivationRandomness` set to the extracted UUID passes the comparison on the first submission. No probe, no burned attempt.

### The oracle (superseded)

A failed submission leaks the expected value:

```
"Invalid Randomness (actual, expected): (null), 8F3C4D1E-....-...."
```

Two-step use: submit a probe, read the expected value from the error, resubmit. It works only if the value survives the probe — it does not, because the session is single-shot. Recorded here for completeness because it independently confirms that the comparison is against a per-session UUID, not a fused constant.

Values that do **not** satisfy the check (all tested): the 32-byte value from `scrt-part1`/`RKCertification` (fused, constant across sessions), `HandshakeRequestMessage` (21 B, per-session, binary), `HRM[:20]`, `BootSessionID`, and every device UUID exposed by lockdown.

---

## Layer 4 — certificate chain

### Algorithm requirement

EC P-256 produces:

```
trustd[129] <Error>: SecKeyVerifySignature failed: Error Domain=NSOSStatusErrorDomain
                     Code=-67808 "RSA signature verification failed, no match"
trustd[129] <Notice>: cert[0]: MissingIntermediate =(leaf)[force]> 0
trustd[129] <Notice>: cert[0]: NonEmptySubject =(path)[]> 0
```

`NonEmptySubject` passes; `MissingIntermediate` is a notice, not the failure. The failure is the RSA mismatch — **use RSA-2048 with PKCS#1 v1.5 SHA-256**.

### Trust anchor

With `UseEnhancedValidation: False` the chain is not validated (`SecCertificateCopyKey` path). A self-signed RSA certificate reaches the same next error as the device's own certificate material:

| Submitted as `DeviceCertificate` | Reaches |
|---|---|
| self-signed RSA-2048 (811 B) | layer 6 |
| `DeviceCertRequest` (456 B DER) | layer 6 |
| `UIKCertification` (10.5 KB) | layer 6 |
| `FairPlayCertChain` (2.8 KB) | layer 6 |
| `RKCertification` (1.3 KB) | layer 6 |

Certificates are not the bottleneck. Any attempt to obtain a genuine Apple signing key (leaked factory keys, test roots) targets a layer that is already open.

---

## Layer 5 — record structure

Derived from the error ladder, since each failure names the next missing element:

| Submitted | Error |
|---|---|
| `AccountToken` (bytes) | `Invalid IMEI/MEID.` |
| nested `{"iphone-activation": {"activation-record": {…}}}` | `Activation record is missing the account token XML.` |
| `AccountTokenXML` alone | `Activation record is missing the account token XML.` |
| `AccountToken` as a dict | `Activation record is missing the account token XML.` |
| `AccountToken` (dict) + `AccountTokenXML` (dict) | `Activation record is missing the account token XML.` |
| **`AccountToken` (bytes) + `AccountTokenXML` (XML text)** | **`Invalid IMEI/MEID.`** |

### Minimal accepted structure

```python
token = {"SerialNumber": SERIAL, "UniqueDeviceID": UDID,
         "ActivationRandomness": randomness}
blob = plistlib.dumps(token)                       # binary plist

record = {
    "AccountToken":          blob,
    "AccountTokenXML":       plistlib.dumps(token, fmt=plistlib.FMT_XML),
    "AccountTokenSignature": rsa_sha256_sign(blob),
    "DeviceCertificate":     rsa_cert_der,
    "SerialNumber":          SERIAL,
    "UniqueDeviceID":        UDID,
    "LDActivationVersion":   2,
    "ActivationRandomness":  randomness,
}
```

Both forms of the token must be present and byte-identical in content. The signature is computed over the binary form.

---

## Layer 6 — baseband ticket

```
Code=-2 "Failed to validate activation record with factory certificates."
  └─ Code=-1 "Invalid IMEI/MEID."
```

### Why it is not a field problem

Ten placement/type variants, all returning the identical error:

| # | Variant |
|---|---|
| 1 | `IMEI` top-level, string |
| 2 | `IMEI` top-level, integer |
| 3 | `IMEI` top-level, bytes |
| 4 | `IMEI` inside `AccountToken` |
| 5 | `IMEI` in both places |
| 6 | `IMEI` + `IMEI2` |
| 7 | `IMEI` + `InternationalMobileEquipmentIdentity` → different error: `Failed to verify account token signature.` |
| 8 | `IMEI` + placeholder `MEID` |
| 9 | full `BasebandRequestInfo` copied into the record |
| 10 | `IMEI` + `BasebandActivationTicket` placeholder |

### Why it is not a SIM problem

Inserting a live SIM changes a lot but not the requirement:

| Field | No SIM | SIM inserted |
|---|---|---|
| `SIMStatus` | `kCTSIMSupportSIMStatusNotInserted` | `kCTSIMSupportSIMStatusReady` |
| `SIMTrayStatus` | `…TrayInsertedNoSIM` | `…TrayInsertedWithSIM` |
| `kCTPostponementInfoServiceProvisioningState` | `False` | `True` |
| `IntegratedCircuitCardIdentity` | absent | present |
| `InternationalMobileSubscriberIdentity` | absent | present |
| `PhoneNumber` | absent | present |
| **`ActivationRequiresActivationTicket`** | **`True`** | **`True`** |

The error stays `Invalid IMEI/MEID.`

### Why the record cannot talk its way out

Attempts to declare a baseband-less device, all returning the identical error:

```
HasBaseband = False
HasBaseband = False + ActivationRequiresActivationTicket = False
BasebandRequestInfo = {}
TelephonyCapability = False + HasBaseband = False
HasBaseband = False + no IMEI + SkipCertValidation
BasebandActivationTicket = RKCertification
BasebandActivationTicket = UIKCertification
```

The daemon queries **real** baseband state; it does not read these from the record. Making the baseband absent requires writing to the Preboot volume — i.e. rootfs write — which is the same entry point the whole problem is about.

### Where a genuine ticket would come from

Apple, in the `/deviceservices/deviceActivation` response, together with the activation record. It is absent from the device before activation: no lockdown key, no `diagnostics_relay` field, and the activation-info contains `BasebandRequestInfo` (the request) but never a ticket (the response).

---

## Consolidated failure ladder

```
no Options
  Invalid activation nonce
    + Options{Skip, NoEnhanced}
      Failed to validate activation record with factory certificates
        + correct randomness (layer 3)
          + correct record structure (layer 5)
            Invalid IMEI/MEID
              + Apple-signed baseband ticket
                [not obtainable locally]
```

Note that layer ordering places the randomness check *inside* certificate validation, which is why a missing randomness surfaces as the outer `Code=-2` message with the nonce text nested beneath it.
