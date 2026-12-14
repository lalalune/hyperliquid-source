"""Tests for exact vector-field reading in the TWAP signing preimage tool.

The committed vectors store quantity/m/asset/nonce/expiry as integers,
b/r/t as booleans, and vaultAddress as null or a 40-hex-char string.
Bool/float lookalikes must not silently alias to a different signed
preimage (quantity=True packed as 1, b=0.9 truncated to 0, b=2 packed
as a non-boolean byte, expiry=False read as a present expiry of 0).
Run from the repository root:

    python3 tests/test_twap_order_signing_preimage_115.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from twap_order_signing_preimage_115 import encode_input, expected_suffix

CHECKS = []


def check(name, condition):
    if not condition:
        raise AssertionError("failed: %s" % name)
    CHECKS.append(name)


BASE = {
    "name": "case",
    "quantity": 5,
    "m": 42,
    "asset": 7,
    "b": True,
    "r": False,
    "t": True,
    "expiry": 123,
    "nonce": 9,
    "vaultAddress": None,
}


def row(**kw):
    return dict(BASE, **kw)


def rejects(fn, **kw):
    try:
        fn(row(**kw))
    except (TypeError, ValueError):
        return True
    return False


def main():
    action, suffix = encode_input(row())
    check("base action quantity", action[8 + 0x38:8 + 0x40] == (5).to_bytes(8, "little"))
    check("base flags", action[8 + 0x4C:8 + 0x4F] == bytes((1, 0, 1)))
    check("base suffix", expected_suffix(row()) ==
          (9).to_bytes(8, "big") + b"\x00" + b"\x00" + (123).to_bytes(8, "big"))
    check("no expiry", expected_suffix(row(expiry=None)) ==
          (9).to_bytes(8, "big") + b"\x00")
    vault = "000102030405060708090a0b0c0d0e0f10111213"
    check("vault suffix", expected_suffix(row(vaultAddress=vault))[8:29] ==
          b"\x01" + bytes.fromhex(vault))

    for field in ("quantity", "m", "asset", "nonce", "expiry"):
        check("%s bool rejected" % field, rejects(encode_input, **{field: True}))
        check("%s float rejected" % field, rejects(encode_input, **{field: 1.0}))
        check("%s negative rejected" % field, rejects(encode_input, **{field: -1}))
    check("quantity past u64 rejected", rejects(encode_input, quantity=1 << 64))
    check("asset past u32 rejected", rejects(encode_input, asset=1 << 32))
    check("nonce bool rejected in suffix", rejects(expected_suffix, nonce=True))
    check("expiry False rejected in suffix", rejects(expected_suffix, expiry=False))

    for field in ("b", "r", "t"):
        check("%s float rejected" % field, rejects(encode_input, **{field: 0.9}))
        check("%s int rejected" % field, rejects(encode_input, **{field: 2}))
        check("%s string rejected" % field, rejects(encode_input, **{field: "true"}))

    check("spaced vault rejected", rejects(encode_input, vaultAddress="00 " * 19 + "00"))
    check("short vault rejected", rejects(expected_suffix, vaultAddress="00" * 19))
    check("non-hex vault rejected", rejects(encode_input, vaultAddress="zz" * 20))

    class LyingVault(str):
        """Claims 40 hex chars via __len__/__iter__ over a different buffer."""

        def __len__(self):
            return 40

        def __iter__(self):
            return iter("0" * 40)

    check("str-subclass vault rejected in encode",
          rejects(encode_input, vaultAddress=LyingVault("ab" * 21)))
    check("str-subclass vault rejected in suffix",
          rejects(expected_suffix, vaultAddress=LyingVault("ab" * 21)))
    check("spaced str-subclass vault rejected",
          rejects(encode_input, vaultAddress=LyingVault("00 " * 19 + "00")))

    print("%d checks pass" % len(CHECKS))


if __name__ == "__main__":
    main()
