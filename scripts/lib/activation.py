#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Shared helpers for the activation-protocol probe scripts.

Device identity comes from the environment so no identifiers are stored in the
repository:

    TARGET_UDID     lockdown UDID, e.g. 00008030-0011223344556677
    TARGET_SERIAL   serial number, e.g. F2LX1234ABCD
    TARGET_IMEI     optional, only used by the IMEI matrix

Nothing here changes device state beyond the five commands mobileactivationd
exposes in the Unactivated state.
"""
from __future__ import annotations

import asyncio
import datetime
import os
import plistlib
import re
from dataclasses import dataclass

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID
from pymobiledevice3.lockdown import create_using_usbmux

SERVICE = "com.apple.mobileactivationd"
DRM_URL = "https://albert.apple.com/deviceservices/drmHandshake"
ACT_URL = "https://albert.apple.com/deviceservices/deviceActivation"
USER_AGENT = "iOS Device Activator (MobileActivation-20 built on Jan 15 2012 at 19:07:28)"

RANDOMNESS_RE = re.compile(
    r"Invalid Randomness \(actual, expected\): \((.*?)\), ([0-9A-Fa-f\-]{8,})"
)

OPTIONS_SKIP = {
    "SkipActivationRandomnessCheck": True,
    "UseEnhancedValidation": False,
    "UseFactoryCertificates": True,
}


def config() -> tuple[str, str]:
    udid = os.environ.get("TARGET_UDID")
    serial = os.environ.get("TARGET_SERIAL")
    if not udid or not serial:
        raise SystemExit("set TARGET_UDID and TARGET_SERIAL first")
    return udid, serial


def banner(title: str) -> None:
    print("\n" + "=" * 78)
    print(title)
    print("=" * 78)


def innermost(result: dict) -> str:
    """Deepest NSLocalizedDescription in a mobileactivation error payload."""
    if not isinstance(result, dict) or result.get("Error") is None:
        return "NO ERROR"
    flat = str(result["Error"]).replace("\n", " ")
    for hit in reversed(re.findall(r'\\"([^\\"]{3,90})\\"', flat)):
        if "UserInfo" not in hit and not hit.startswith("Error Domain"):
            return hit
    return flat[-200:]


def parse_randomness(result: dict) -> tuple[str | None, str | None]:
    """Return (actual, expected) from an 'Invalid Randomness' error, if present."""
    match = RANDOMNESS_RE.search(str(result.get("Error", "")))
    if not match:
        return None, None
    return match.group(1), match.group(2)


# --------------------------------------------------------------------------- #
# certificates
# --------------------------------------------------------------------------- #
def rsa_key_and_cert(key_size: int = 2048) -> tuple[rsa.RSAPrivateKey, bytes]:
    """RSA self-signed cert. RSA is required: trustd rejects EC on this path."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    return key, _self_signed(key, key.public_key())


def ec_key_and_cert(curve=None) -> tuple[ec.EllipticCurvePrivateKey, bytes]:
    """EC self-signed cert, kept to reproduce the RSA-vs-EC finding."""
    curve = curve or ec.SECP256R1()
    key = ec.generate_private_key(curve)
    return key, _self_signed(key, key.public_key())


def rsa_chain() -> tuple[rsa.RSAPrivateKey, bytes]:
    """root CA -> intermediate CA -> leaf; returns (leaf key, concatenated DER chain)."""
    now = datetime.datetime.now(datetime.timezone.utc)
    enc = serialization.Encoding.DER

    def name(cn: str) -> x509.Name:
        return x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Apple Inc."),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ])

    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root_name = name("Apple Root CA")
    root = (x509.CertificateBuilder()
            .subject_name(root_name).issuer_name(root_name)
            .public_key(root_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=2), critical=True)
            .sign(root_key, hashes.SHA256()))

    inter_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    inter_name = name("Apple iPhone Device CA")
    inter = (x509.CertificateBuilder()
             .subject_name(inter_name).issuer_name(root_name)
             .public_key(inter_key.public_key())
             .serial_number(x509.random_serial_number())
             .not_valid_before(now - datetime.timedelta(days=1))
             .not_valid_after(now + datetime.timedelta(days=3650))
             .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
             .sign(root_key, hashes.SHA256()))

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = (x509.CertificateBuilder()
            .subject_name(name("Apple iPhone Device"))
            .issuer_name(inter_name)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(inter_key, hashes.SHA256()))

    chain = leaf.public_bytes(enc) + inter.public_bytes(enc) + root.public_bytes(enc)
    return leaf_key, chain


def _self_signed(key, public_key) -> bytes:
    name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Apple Inc."),
        x509.NameAttribute(NameOID.COMMON_NAME, "Apple iPhone Device CA"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


# --------------------------------------------------------------------------- #
# device interaction
# --------------------------------------------------------------------------- #
async def connect():
    return await create_using_usbmux()


async def send(ld, payload: dict) -> dict:
    try:
        async with await ld.start_lockdown_service(SERVICE) as svc:
            return await svc.send_recv_plist(payload)
    except Exception as exc:  # noqa: BLE001 - daemon may terminate the connection
        return {"Error": f"<{type(exc).__name__}: {exc}>"}


async def command(ld, name: str, value=None) -> dict:
    payload = {"Command": name}
    if value is not None:
        payload["Value"] = value
    return await send(ld, payload)


@dataclass
class Session:
    value: dict          # CreateTunnel1SessionInfoRequest -> Value
    handshake: bytes     # drmHandshake response body
    info: dict           # CreateTunnel1ActivationInfoRequest -> Value
    inner: dict          # parsed ActivationInfoXML


async def open_session(ld, post_activation: bool = True) -> Session | None:
    """Run the full documented session flow.

    post_activation posts the activation-info to Apple as well, which is what
    puts the daemon into the state where layer 3 is evaluated.
    """
    resp = await command(ld, "CreateTunnel1SessionInfoRequest")
    value = resp.get("Value")
    if not isinstance(value, dict):
        print("  session info refused:", innermost(resp))
        return None

    # NOTE: the whole Value dict is serialised, not just CollectionBlob.
    handshake = requests.post(
        DRM_URL,
        data=plistlib.dumps(value),
        headers={
            "Content-Type": "application/x-apple-plist",
            "Accept": "application/xml",
            "User-Agent": USER_AGENT,
            "Expect": "100-continue",
        },
        timeout=30,
    )
    if handshake.status_code != 200 or not handshake.content:
        print(f"  drmHandshake failed: HTTP {handshake.status_code}, "
              f"{len(handshake.content)} B")
        return None

    info = await command(ld, "CreateTunnel1ActivationInfoRequest", handshake.content)
    if "Error" in info:
        print("  activation info failed:", innermost(info))
        return None

    value_out = info["Value"]
    inner = plistlib.loads(value_out["ActivationInfoXML"])

    if post_activation:
        requests.post(
            ACT_URL,
            data={"activation-info": plistlib.dumps(value_out)},
            headers={"Accept": "application/xml", "User-Agent": USER_AGENT,
                     "Expect": "100-continue"},
            timeout=30,
        )

    return Session(value=value, handshake=handshake.content, info=value_out, inner=inner)


def randomness_of(session: Session) -> str:
    return session.inner["ActivationRequestInfo"]["ActivationRandomness"]


# --------------------------------------------------------------------------- #
# record building
# --------------------------------------------------------------------------- #
def build_record(
    udid: str,
    serial: str,
    randomness: str,
    *,
    key=None,
    cert: bytes | None = None,
    token_extra: dict | None = None,
    record_extra: dict | None = None,
    with_xml: bool = True,
    xml_format=plistlib.FMT_XML,
    token_as_dict: bool = False,
) -> dict:
    """Build an activation record.

    The structure that gets furthest is AccountToken (binary plist) plus
    AccountTokenXML (XML text) plus a signature over the binary form.
    """
    if key is None or cert is None:
        key, cert = rsa_key_and_cert()

    token = {"SerialNumber": serial, "UniqueDeviceID": udid,
             "ActivationRandomness": randomness}
    if token_extra:
        token.update(token_extra)

    blob = plistlib.dumps(token)
    if isinstance(key, ec.EllipticCurvePrivateKey):
        signature = key.sign(blob, ec.ECDSA(hashes.SHA256()))
    else:
        signature = key.sign(blob, padding.PKCS1v15(), hashes.SHA256())

    record = {
        "AccountToken": token if token_as_dict else blob,
        "AccountTokenSignature": signature,
        "DeviceCertificate": cert,
        "SerialNumber": serial,
        "UniqueDeviceID": udid,
        "LDActivationVersion": 2,
        "ActivationRandomness": randomness,
    }
    if with_xml:
        record["AccountTokenXML"] = plistlib.dumps(token, fmt=xml_format)
    if record_extra:
        record.update(record_extra)
    return record


def pem_to_der(pem: bytes | None) -> bytes | None:
    if not pem:
        return None
    import base64
    text = pem.decode("utf-8", "replace") if isinstance(pem, bytes) else str(pem)
    body = "".join(line.strip() for line in text.splitlines() if "-----" not in line)
    try:
        return base64.b64decode(body)
    except Exception:  # noqa: BLE001
        return None


def run(coro):
    return asyncio.run(coro)
