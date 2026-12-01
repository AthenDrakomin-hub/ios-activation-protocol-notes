#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Layer 3: extract the device's own ActivationRandomness without burning the
single per-session submission attempt, then verify it with one submission.

    export TARGET_UDID=... TARGET_SERIAL=...
    python extract_randomness.py
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))

import activation as act  # noqa: E402


async def main() -> None:
    udid, serial = act.config()
    ld = await act.connect()

    act.banner("open session")
    session = await act.open_session(ld)
    if session is None:
        print("  could not open a session")
        return

    act.banner("where the randomness lives")
    inner = session.inner
    print("  ActivationInfoXML top-level keys:", list(inner.keys()))
    print("  ActivationRequestInfo:")
    for key, value in inner.get("ActivationRequestInfo", {}).items():
        print(f"    {key:<34} = {value!r}")

    randomness = act.randomness_of(session)
    print(f"\n  extracted ActivationRandomness = {randomness}")

    act.banner("verify: one submission, randomness included")
    record = act.build_record(udid, serial, randomness)
    result = await act.send(ld, {"Command": "HandleActivationInfoRequest",
                                 "Value": record,
                                 "Options": act.OPTIONS_SKIP})
    error = act.innermost(result)
    actual, expected = act.parse_randomness(result)

    print("  innermost error:", error)
    if expected is not None:
        match = expected.upper() == randomness.upper()
        print(f"  actual   = {actual}")
        print(f"  expected = {expected}")
        print(f"  -> {'MATCH' if match else 'MISMATCH'}")
    elif error == "Invalid IMEI/MEID.":
        print("  -> randomness accepted, we are past layer 3 and at layer 6")
    elif "nonce" in error.lower():
        print("  -> still at the nonce gate")

    act.banner("final state")
    print("  ActivationState =", await ld.get_value(key="ActivationState"))


if __name__ == "__main__":
    act.run(main())
