#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Walk the six activation-record validation layers on an iOS 27 device and print
the innermost error at each step.

Research tool. It only uses the five commands mobileactivationd exposes in the
Unactivated state. It does not modify device state; the device stays Unactivated.

Usage:
    export TARGET_UDID=0000...        # lockdown UDID
    export TARGET_SERIAL=XXXXXXXXXXX  # serial number
    python probe_activation_layers.py

Requires: pymobiledevice3, cryptography, requests
"""
from __future__ import annotations

import asyncio
import datetime
import os
import plistlib
import re
from pathlib import Path

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID
from pymobiledevice3.lockdown import create_using_usbmux

SERVICE = "com.apple.mobileactivationd"
DRM_URL = "https://albert.apple.com/deviceservices/drmHandshake"
ACT_URL = "https://albert.apple.com/deviceservices/deviceActivation"
UA = "iOS Device Activator (MobileActivation-20 built on Jan 15 2012 at 19:07:28)"

UDID = os.environ.get("TARGET_UDID", "<UDID>")
SERIAL = os.environ.get("TARGET_SERIAL", "<SERIAL>")

OPTIONS = {
    "SkipActivationRandomnessCheck": True,
    "UseEnhancedValidation": False,
    "UseFactoryCertificates": True,
}

RAND_RE = re.compile(r"Invalid Randomness \(actual, expected\): \((.*?)\), ([0-9A-Fa-f\-]{8,})")


def banner(title: str) -> None:
    print("\n" + "=" * 78)
    print(title)
    print("=" * 78)


def innermost(result: dict) -> str:
    """Pull the deepest NSLocalizedDescription out of a mobileactivation error."""
    if result.get("Error") is None:
        return "NO ERROR  <<<<<"
    flat = str(result["Error"]).replace("\n", " ")
    hits = re.findall(r'\\"([^\\"]{3,90})\\"', flat)
    for h in reversed(hits):
        if "UserInfo" not in h and not h.startswith("Error Domain"):
            return h
    return flat[-200:]


def make_cert() -> tuple[rsa.RSAPrivateKey, bytes]:
    """RSA-2048 self-signed cert.

    RSA matters: trustd rejects EC signatures on this path with
    'SecKeyVerifySignature failed ... RSA signature verification failed'.
    """
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Apple Inc."),
        x509.NameAttribute(NameOID.COMMON_NAME, "Apple iPhone Device CA"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert.public_bytes(serialization.Encoding.DER)


KEY, CERT = make_cert()


async def send(ld, data: dict) -> dict:
    try:
        async with await ld.start_lockdown_service(SERVICE) as svc:
            return await svc.send_recv_plist(data)
    except Exception as exc:  # noqa: BLE001 - surface anything the daemon does
        return {"Error": f"<{type(exc).__name__}: {exc}>"}


async def fetch_activation_info(ld) -> dict | None:
    """Full session flow. Returns the parsed ActivationInfoXML dict."""
    async with await ld.start_lockdown_service(SERVICE) as svc:
        resp = await svc.send_recv_plist({"Command": "CreateTunnel1SessionInfoRequest"})
    value = resp.get("Value")
    if not isinstance(value, dict):
        print("  session info refused:", resp)
        return None

    handshake = requests.post(
        DRM_URL,
        data=plistlib.dumps(value),
        headers={
            "Content-Type": "application/x-apple-plist",
            "Accept": "application/xml",
            "User-Agent": UA,
            "Expect": "100-continue",
        },
        timeout=30,
    )
    print(f"  drmHandshake: HTTP {handshake.status_code}, {len(handshake.content)} B")
    if handshake.status_code != 200:
        return None

    async with await ld.start_lockdown_service(SERVICE) as svc:
        info = await svc.send_recv_plist({
            "Command": "CreateTunnel1ActivationInfoRequest",
            "Value": handshake.content,
        })
    if "Error" in info:
        print("  CreateTunnel1ActivationInfoRequest:", innermost(info))
        return None

    return plistlib.loads(info["Value"]["ActivationInfoXML"])


def build_record(randomness: str, with_xml: bool = True, extra: dict | None = None) -> dict:
    token = {
        "SerialNumber": SERIAL,
        "UniqueDeviceID": UDID,
        "ActivationRandomness": randomness,
    }
    blob = plistlib.dumps(token)
    record = {
        "AccountToken": blob,
        "AccountTokenSignature": KEY.sign(blob, padding.PKCS1v15(), hashes.SHA256()),
        "DeviceCertificate": CERT,
        "SerialNumber": SERIAL,
        "UniqueDeviceID": UDID,
        "LDActivationVersion": 2,
        "ActivationRandomness": randomness,
    }
    if with_xml:
        record["AccountTokenXML"] = plistlib.dumps(token, fmt=plistlib.FMT_XML)
    if extra:
        record.update(extra)
    return record


async def main() -> None:
    ld = await create_using_usbmux()
    print(f"device  : {ld.udid}")
    print(f"type    : {await ld.get_value(key='ProductType')}")
    print(f"version : {await ld.get_value(key='ProductVersion')}")
    print(f"state   : {await ld.get_value(key='ActivationState')}")

    banner("Layer 1 — service surface")
    async with await ld.start_lockdown_service(SERVICE) as svc:
        print("  GetActivationStateRequest ->",
              (await svc.send_recv_plist({"Command": "GetActivationStateRequest"})).get("Value"))

    banner("Layer 2 — Options ignored (control)")
    info = await fetch_activation_info(ld)
    if info is None:
        print("  could not obtain activation-info, stopping")
        return
    randomness = info["ActivationRequestInfo"]["ActivationRandomness"]
    print(f"  ActivationRandomness (layer 3 value) = {randomness}")

    result = await send(ld, {"Command": "HandleActivationInfoRequest",
                             "Value": build_record(randomness, with_xml=False)})
    print("  without proper record :", innermost(result))

    banner("Layer 3 — zero-burn randomness extraction")
    print(f"  extracted from ActivationInfoXML: {randomness}")
    print("  (one submission per session; no probe needed)")

    banner("Layer 4/5 — record structure + RSA cert")
    result = await send(ld, {"Command": "HandleActivationInfoRequest",
                             "Value": build_record(randomness),
                             "Options": OPTIONS})
    print("  innermost error:", innermost(result))
    m = RAND_RE.search(str(result.get("Error", "")))
    if m:
        print(f"  randomness actual={m.group(1)} expected={m.group(2)}")

    banner("Layer 6 — baseband requirement")
    bb = info.get("BasebandRequestInfo", {})
    for key in ("ActivationRequiresActivationTicket", "BasebandActivationTicketVersion",
                "SIMStatus", "SupportsPostponement"):
        print(f"  {key:<38} = {bb.get(key)!r}")
    print("\n  This layer needs an Apple-signed baseband activation ticket.")
    print("  No field placement or type variant changes the 'Invalid IMEI/MEID' outcome.")

    banner("final state")
    print("  ActivationState =", await ld.get_value(key="ActivationState"))
    print("  BrickState      =", await ld.get_value(key="BrickState"))


if __name__ == "__main__":
    asyncio.run(main())
