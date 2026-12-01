#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Layers 4-6: matrix over certificate material, record structure and baseband
declarations. Each case opens a fresh session because layer 3 allows only one
submission per session.

    export TARGET_UDID=... TARGET_SERIAL=...
    export TARGET_IMEI=...            # optional, for the IMEI cases
    python record_matrix.py [cert|structure|imei|baseband|all]
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))

import activation as act  # noqa: E402


async def submit(ld, udid, serial, record_builder):
    """Open a fresh session, build a record with its randomness, submit once."""
    session = await act.open_session(ld)
    if session is None:
        return "session failed"
    randomness = act.randomness_of(session)
    record = record_builder(randomness, session)
    result = await act.send(ld, {"Command": "HandleActivationInfoRequest",
                                 "Value": record,
                                 "Options": act.OPTIONS_SKIP})
    error = act.innermost(result)
    actual, expected = act.parse_randomness(result)
    if expected is not None:
        return f"{error}  (actual={actual} expected={expected})"
    return error


async def case_cert(ld, udid, serial) -> None:
    act.banner("layer 4 - certificate material")
    rsa_key, rsa_cert = act.rsa_key_and_cert()
    ec_key, ec_cert = act.ec_key_and_cert()
    chain_key, chain = act.rsa_chain()

    cases = [
        ("EC P-256 self-signed", lambda r, s: act.build_record(
            udid, serial, r, key=ec_key, cert=ec_cert)),
        ("RSA-2048 self-signed", lambda r, s: act.build_record(
            udid, serial, r, key=rsa_key, cert=rsa_cert)),
        ("RSA three-level chain", lambda r, s: act.build_record(
            udid, serial, r, key=chain_key, cert=chain)),
    ]

    for label, builder in cases:
        print(f"\n  {label}")
        print("   ", await submit(ld, udid, serial, builder))

    # certificate material supplied by the device itself
    extra = [
        ("device DeviceCertRequest", lambda r, s: act.build_record(
            udid, serial, r, cert=act.pem_to_der(s.inner.get("DeviceCertRequest")) or b"")),
        ("device UIKCertification", lambda r, s: act.build_record(
            udid, serial, r,
            cert=s.inner.get("UIKCertification", {}).get("UIKCertification", b""))),
        ("device FairPlayCertChain", lambda r, s: act.build_record(
            udid, serial, r, cert=s.info.get("FairPlayCertChain", b""))),
        ("device RKCertification", lambda r, s: act.build_record(
            udid, serial, r, cert=s.info.get("RKCertification", b""))),
    ]
    for label, builder in extra:
        print(f"\n  {label}")
        print("   ", await submit(ld, udid, serial, builder))


async def case_structure(ld, udid, serial) -> None:
    act.banner("layer 5 - record structure")
    key, cert = act.rsa_key_and_cert()

    cases = [
        ("token bytes only", lambda r, s: act.build_record(
            udid, serial, r, key=key, cert=cert, with_xml=False)),
        ("token bytes + XML text  (correct)",
         lambda r, s: act.build_record(udid, serial, r, key=key, cert=cert)),
        ("token bytes + binary XML", lambda r, s: act.build_record(
            udid, serial, r, key=key, cert=cert, xml_format=__import__("plistlib").FMT_BINARY)),
        ("token as dict", lambda r, s: act.build_record(
            udid, serial, r, key=key, cert=cert, token_as_dict=True)),
        ("nested iphone-activation", lambda r, s: {
            "iphone-activation": {"activation-record": act.build_record(
                udid, serial, r, key=key, cert=cert)}}),
    ]
    for label, builder in cases:
        print(f"\n  {label}")
        print("   ", await submit(ld, udid, serial, builder))


async def case_imei(ld, udid, serial) -> None:
    act.banner("layer 6 - IMEI/MEID placement")
    imei = os.environ.get("TARGET_IMEI")
    if not imei:
        print("  TARGET_IMEI not set, skipping")
        return

    cases = [
        ("IMEI top-level string", {"IMEI": imei}, None),
        ("IMEI top-level int", {"IMEI": int(imei)}, None),
        ("IMEI top-level bytes", {"IMEI": imei.encode()}, None),
        ("IMEI inside token", None, {"IMEI": imei}),
        ("IMEI both places", {"IMEI": imei}, {"IMEI": imei}),
        ("InternationalMobileEquipmentIdentity", {"InternationalMobileEquipmentIdentity": imei}, None),
        ("MEID placeholder", {"IMEI": imei, "MEID": imei[:14]}, None),
    ]
    for label, record_extra, token_extra in cases:
        def builder(r, s, record_extra=record_extra, token_extra=token_extra):
            return act.build_record(udid, serial, r,
                                    record_extra=record_extra,
                                    token_extra=token_extra)
        print(f"\n  {label}")
        print("   ", await submit(ld, udid, serial, builder))


async def case_baseband(ld, udid, serial) -> None:
    act.banner("layer 6 - baseband declarations")
    cases = [
        ("HasBaseband=False", {"HasBaseband": False}),
        ("HasBaseband=False + no ticket requirement",
         {"HasBaseband": False, "ActivationRequiresActivationTicket": False}),
        ("empty BasebandRequestInfo", {"BasebandRequestInfo": {}}),
        ("TelephonyCapability=False + HasBaseband=False",
         {"HasBaseband": False, "TelephonyCapability": False}),
    ]
    for label, record_extra in cases:
        def builder(r, s, record_extra=record_extra):
            return act.build_record(udid, serial, r, record_extra=record_extra)
        print(f"\n  {label}")
        print("   ", await submit(ld, udid, serial, builder))

    act.banner("layer 6 - baseband request info as reported by the device")
    session = await act.open_session(ld)
    if session:
        for key_, value in session.inner.get("BasebandRequestInfo", {}).items():
            if isinstance(value, (bytes, bytearray)):
                print(f"  {key_:<52} = bytes[{len(value)}]")
            else:
                print(f"  {key_:<52} = {value!r}")


async def main() -> None:
    udid, serial = act.config()
    which = sys.argv[1] if len(sys.argv) > 1 else "all"
    ld = await act.connect()

    print("device:", ld.udid, "|", await ld.get_value(key="ProductType"),
          "|", await ld.get_value(key="ProductVersion"),
          "| state:", await ld.get_value(key="ActivationState"))

    if which in ("cert", "all"):
        await case_cert(ld, udid, serial)
    if which in ("structure", "all"):
        await case_structure(ld, udid, serial)
    if which in ("imei", "all"):
        await case_imei(ld, udid, serial)
    if which in ("baseband", "all"):
        await case_baseband(ld, udid, serial)

    act.banner("final state")
    print("  ActivationState =", await ld.get_value(key="ActivationState"))
    print("  BrickState      =", await ld.get_value(key="BrickState"))


if __name__ == "__main__":
    act.run(main())
