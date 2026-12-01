#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Layer 1: enumerate the lockdown service surface and the mobileactivationd
command set on a device stuck in the Unactivated state.

    export TARGET_UDID=... TARGET_SERIAL=...
    python service_surface.py
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))

import activation as act  # noqa: E402

SERVICES = [
    "com.apple.mobileactivationd",
    "com.apple.afc",
    "com.apple.afc2",
    "com.apple.mobile.heartbeat",
    "com.apple.mobile.installation_proxy",
    "com.apple.mobile.diagnostics_relay",
    "com.apple.mobilesync",
    "com.apple.mobilebackup2",
    "com.apple.pcapd",
    "com.apple.syslog_relay",
    "com.apple.mobile.assertion_agent",
    "com.apple.springboardservices",
    "com.apple.mobile.MobileStorageMounter",
    "com.apple.mobilegestalt",
    "com.apple.cache_delete",
    "com.apple.file_relay",
    "com.apple.crashreportmover",
    "com.apple.crashreportcopymobile",
    "com.apple.mobile.software_update",
    "com.apple.MobileInternetSharing",
]

COMMANDS = [
    "GetActivationStateRequest",
    "CreateTunnel1SessionInfoRequest",
    "CreateTunnel1ActivationInfoRequest",
    "HandleActivationInfoRequest",
    "HandleActivationInfoWithSessionRequest",
    "DeactivateRequest",
    # plausible-but-absent
    "GetActivationRandomnessRequest",
    "GetRandomnessRequest",
    "GetNonceRequest",
    "GetUCRTRequest",
    "GetTicketRequest",
    "GetBasebandTicketRequest",
    "RequestBasebandTicketRequest",
    "GetActivationTicketRequest",
    "GetActivationRecordRequest",
    "GetActivationInfoRequest",
    "GetHactivationRequest",
    "IsHactivatedRequest",
    "SkipActivationRequest",
    "SetActivationStateRequest",
]


async def main() -> None:
    ld = await act.connect()
    act.banner("device")
    print("  udid    :", ld.udid)
    print("  type    :", await ld.get_value(key="ProductType"))
    print("  version :", await ld.get_value(key="ProductVersion"))
    print("  state   :", await ld.get_value(key="ActivationState"))

    act.banner("lockdown services")
    available, refused = [], []
    for name in SERVICES:
        try:
            svc = await ld.start_lockdown_service(name)
            try:
                close = getattr(svc, "close", None)
                if close:
                    await close()
            except Exception:  # noqa: BLE001
                pass
            available.append(name)
            print(f"  AVAILABLE  {name}")
        except Exception as exc:  # noqa: BLE001
            refused.append(name)
            print(f"  REFUSED    {name:<42} {type(exc).__name__}")
    print(f"\n  available {len(available)} / refused {len(refused)}")
    if "com.apple.mobile.installation_proxy" in refused:
        print("  note: installation_proxy refused -> no IPA-based tooling can be used")

    act.banner("mobileactivationd command set")
    for name in COMMANDS:
        result = await act.command(ld, name)
        value = result.get("Value")
        if value is not None:
            if isinstance(value, dict):
                print(f"  OK   {name:<42} dict keys={list(value.keys())[:6]}")
            elif isinstance(value, (bytes, bytearray)):
                print(f"  OK   {name:<42} bytes[{len(value)}]")
            else:
                print(f"  OK   {name:<42} {value!r}"[:140])
        else:
            print(f"  NO   {name:<42} {act.innermost(result)[:60]}")

    act.banner("lockdown keys that historically existed")
    for key in ("ActivationRandomness", "ActivationInfo", "UCRT", "ActivationLockStatus",
                "BasebandTicket", "BasebandActivationTicket", "FusingStatus"):
        try:
            print(f"  {key:<30} = {await ld.get_value(key=key)!r}")
        except Exception:  # noqa: BLE001
            print(f"  {key:<30} = <missing>")

    act.banner("final state")
    print("  ActivationState =", await ld.get_value(key="ActivationState"))
    print("  BrickState      =", await ld.get_value(key="BrickState"))


if __name__ == "__main__":
    act.run(main())
