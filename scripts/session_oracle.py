#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Layer 3, research variant: the error-message oracle.

This reproduces the *superseded* technique. A failed submission leaks the value
the daemon expected:

    "Invalid Randomness (actual, expected): (null), <UUID>"

Resubmitting that value in the same session fails, because layer 3 allows only
one submission per session. The point of this script is to demonstrate that the
comparison target is a per-session UUID rather than a fused constant — which is
why `extract_randomness.py` is the technique that actually works.

    export TARGET_UDID=... TARGET_SERIAL=...
    python session_oracle.py
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))

import activation as act  # noqa: E402


async def attempt(ld, udid, serial, randomness: str | None) -> tuple[str, str | None, str | None]:
    session = await act.open_session(ld)
    if session is None:
        return "session failed", None, None
    value = randomness if randomness is not None else act.randomness_of(session)
    record = act.build_record(udid, serial, value)
    result = await act.send(ld, {"Command": "HandleActivationInfoRequest",
                                 "Value": record,
                                 "Options": act.OPTIONS_SKIP})
    actual, expected = act.parse_randomness(result)
    return act.innermost(result), actual, expected


async def main() -> None:
    udid, serial = act.config()
    ld = await act.connect()

    act.banner("round 1 - probe with a value the daemon will reject")
    # A record whose randomness does not match: omit it entirely.
    session = await act.open_session(ld)
    if session is None:
        return
    expected_session_value = act.randomness_of(session)
    record = act.build_record(udid, serial, expected_session_value)
    record.pop("ActivationRandomness", None)
    record["AccountToken"] = __import__("plistlib").dumps(
        {"SerialNumber": serial, "UniqueDeviceID": udid})
    result = await act.send(ld, {"Command": "HandleActivationInfoRequest",
                                 "Value": record,
                                 "Options": act.OPTIONS_SKIP})
    error = act.innermost(result)
    actual, expected = act.parse_randomness(result)

    print("  innermost error:", error)
    print(f"  actual   = {actual}")
    print(f"  expected = {expected}")
    print(f"  session's own value = {expected_session_value}")
    if expected and expected.upper() == expected_session_value.upper():
        print("  -> the leaked value IS the session value from ActivationInfoXML")
    elif expected:
        print("  -> the leaked value differs; the comparison happens against a "
              "state the error path advanced")

    act.banner("round 2 - resubmit the leaked value in the same session")
    if expected:
        record2 = act.build_record(udid, serial, expected)
        result2 = await act.send(ld, {"Command": "HandleActivationInfoRequest",
                                      "Value": record2,
                                      "Options": act.OPTIONS_SKIP})
        print("  innermost error:", act.innermost(result2))
        print("\n  A nonce error here is expected: the session is single-shot.")
        print("  This is why the zero-burn extraction in extract_randomness.py "
              "is the correct approach.")

    act.banner("final state")
    print("  ActivationState =", await ld.get_value(key="ActivationState"))


if __name__ == "__main__":
    act.run(main())
