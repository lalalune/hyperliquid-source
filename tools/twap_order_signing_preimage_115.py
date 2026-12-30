#!/usr/bin/env python3
"""Verify three synthetic node #115 TWAP-order signing vectors offline.

This explicitly runs the pinned original instruction bytes inside the existing
x86-64 interpreter. It never launches the captured ELF as a process.

    python3 tools/twap_order_signing_preimage_115.py --verify
"""
from __future__ import annotations

import argparse
import json

def _strict_json_unique_object(pairs):
    """Refuse duplicate object keys (plain json.loads silently
    keeps only the last value for a repeated key)."""
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON object key: {key!r}")
        obj[key] = value
    return obj


def _strict_json_reject_constant(name):
    """Refuse NaN/Infinity/-Infinity, which are not valid JSON
    but plain json.loads accepts."""
    raise ValueError(f"non-finite JSON constant: {name}")


def _strict_json_finite_float(text):
    """Refuse float literals that overflow to inf (e.g. 1e999)."""
    value = float(text)
    if value != value or value in (float("inf"), float("-inf")):
        raise ValueError(f"non-finite JSON number: {text}")
    return value


def _strict_json_loads(text):
    """json.loads refusing duplicate keys and non-finite numbers,
    so corrupted or hand-edited evidence cannot pass a check its
    bytes should fail. Hook errors are re-raised as
    json.JSONDecodeError so existing except clauses keep working;
    normal documents parse identically to plain json.loads."""
    try:
        return json.loads(
            text,
            object_pairs_hook=_strict_json_unique_object,
            parse_constant=_strict_json_reject_constant,
            parse_float=_strict_json_finite_float,
        )
    except json.JSONDecodeError:
        raise
    except ValueError as exc:
        doc = text if isinstance(text, str) else ""
        raise json.JSONDecodeError(str(exc), doc, 0) from exc


def _strict_json_load(fp):
    """_strict_json_loads for a file object (json.load analogue)."""
    return _strict_json_loads(fp.read())

from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-twap-order-signing-writer"
VECTORS = PACKET / "twap_order_signing_vectors.json"
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_signing_digest_115 as emu  # noqa: E402

HELPER_CLOSURE = (
    0x167E9D0,
    0x1686260,
    0x36B1600,
    0x3C20F20,
    0x3D34470,
    0x3D4F6D0,
    0x3D517E0,
    0x3D51F40,
    0x3D520D0,
    0x3D52310,
    0x4199640,
    0x41C57F0,
    0x41C6110,
    0x43BD550,
    0x43BD910,
    0x471B870,
    0x5C43040,
    0x5C449C0,
)


class VerificationError(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if type(condition) is not bool:
        raise VerificationError('requirement condition must be exact bool')
    if type(message) is not str:
        raise VerificationError('requirement message must be exact str')
    if not condition:
        raise VerificationError(message)


def _field(record, name):
    # A str-subclass key hash/eq-matches the documented field name,
    # so plain subscript would read the field from a key that is
    # not the field name. Only an exact str key spells the field;
    # a missing one keeps KeyError.
    if not any(type(key) is str and key == name for key in record):
        raise KeyError(name)
    return record[name]


def _check_store_key(record, name):
    # A pre-existing respelled key would keep the store under that
    # spelling (the exact-key store lands in the same slot).
    if any(key == name and type(key) is not str for key in record):
        raise ValueError("%s key is not an exact str" % name)

def _exact_uint(row: dict, field: str, bits: int) -> int:
    """One vector field at its wire width.

    The signing vectors are JSON: a bool quantity/nonce aliases
    0/1 in struct.pack, a float asset crashes raw, and a negative
    or over-wide value raises struct.error instead of naming the
    malformed vector. Only an exact int inside the field width
    spells the signed quantity, asset, nonce or expiry.
    """
    value = _field(row, field)
    require(type(value) is int and 0 <= value < 1 << bits,
            f"{row.get('name')}: {field} must be an exact u{bits}")
    return value


def _exact_flag(row: dict, field: str) -> int:
    """One b/r/t flag: the vectors spell them as JSON booleans, so
    int() coercion of 1, 1.9 or "1" must not silently sign a flag
    the vector never stated."""
    value = _field(row, field)
    require(type(value) is bool,
            f"{row.get('name')}: {field} must be an exact bool")
    return int(value)


def _exact_selector(row: dict) -> int:
    """The selector lands in rdx, one native qword: a bool/float/str
    spelling, a negative, or a value past 2**64-1 is not that qword
    and must refuse before the emulator, like every other field."""
    return _exact_uint(row, "selector", 64)


def _exact_expiry(row: dict):
    expiry = _field(row, "expiry")
    if expiry is None:
        return None
    return _exact_uint(row, "expiry", 64)


def _exact_vault(row: dict):
    """The vault address is 20 raw bytes spelled as 40 hex chars:
    bytes.fromhex alone also accepts embedded spaces, so a spaced
    spelling would sign an address the vector never wrote."""
    address = _field(row, "vaultAddress")
    if address is None:
        return None
    require(type(address) is str and len(address) == 40
            and all(c in "0123456789abcdefABCDEF" for c in address),
            f"{row.get('name')}: vault address must be 40 hex chars")
    return bytes.fromhex(address)


def encode_input(row: dict) -> tuple[bytes, bytes]:
    """Build only the tagged action record and wrapper suffix used by this packet."""
    require(type(row) is dict, "signing vector row must be an exact dict")
    action = bytearray(0x200)
    struct.pack_into("<Q", action, 0, 0xAA)  # dispatcher tag `twapOrder`
    struct.pack_into("<Q", action, 8, 0x8000000000000001)  # details absent
    struct.pack_into("<Q", action, 8 + 0x38, _exact_uint(row, "quantity", 64))
    struct.pack_into("<Q", action, 8 + 0x40, _exact_uint(row, "m", 64))
    struct.pack_into("<I", action, 8 + 0x48, _exact_uint(row, "asset", 32))
    action[8 + 0x4C:8 + 0x4F] = bytes(
        (_exact_flag(row, "b"), _exact_flag(row, "r"), _exact_flag(row, "t")))

    suffix = bytearray(0x30)
    expiry = _exact_expiry(row)
    struct.pack_into("<I", suffix, 0, int(expiry is not None))
    struct.pack_into("<Q", suffix, 8, expiry or 0)
    struct.pack_into("<Q", suffix, 0x10, _exact_uint(row, "nonce", 64))
    address_bytes = _exact_vault(row)
    if address_bytes is not None:
        suffix[0x18] = 1
        suffix[0x19:0x19 + 20] = address_bytes
    return bytes(action), bytes(suffix)


def expected_suffix(row: dict) -> bytes:
    """Independently encode the observed nonce, vault and optional expiry suffix."""
    require(type(row) is dict, "signing vector row must be an exact dict")
    address_bytes = _exact_vault(row)
    vault = b"\x00" if address_bytes is None else b"\x01" + address_bytes
    expiry = _exact_expiry(row)
    expiry_part = b"" if expiry is None else b"\x00" + expiry.to_bytes(8, "big")
    return _exact_uint(row, "nonce", 64).to_bytes(8, "big") + vault + expiry_part


def run_case(rig: emu.Rig, row: dict) -> dict:
    action, suffix = encode_input(row)
    selector = _exact_selector(row)
    machine, memory = rig.m, rig.m.memory
    rig.reset()
    memory.put_bytes(emu.ACT, action)
    suffix_ptr = emu.ACT + 0x300
    memory.put_bytes(suffix_ptr, suffix)
    memory.put_bytes(emu.OUT, bytes(0x80))
    updates: list[bytes] = []
    original_step = machine.step

    def capture_update(instruction):
        if instruction.va == rig.update:
            ptr, length = machine.regs[emu.RSI], machine.regs[emu.RDX]
            updates.append(memory.bytes_at(ptr, length) if length else b"")
        return original_step(instruction)

    machine.step = capture_update
    try:
        machine.run(0x36AA9A0, {
            emu.RDI: emu.OUT,
            emu.RSI: emu.ACT,
            emu.RDX: selector,
            emu.RCX: suffix_ptr,
        })
    finally:
        machine.step = original_step

    require(len(updates) == 1, f"{row['name']}: expected one original update call")
    preimage = updates[0]
    output = memory.bytes_at(emu.OUT, 64)
    tag_ptr = memory.read(emu.OUT + 8, 8)
    tag = memory.bytes_at(tag_ptr, 1)
    digest = output[24:56]
    require(memory.read(emu.OUT, 8) == 1, f"{row['name']}: result variant")
    require(memory.read(emu.OUT + 16, 8) == 1, f"{row['name']}: tag length")
    require(memory.read(emu.OUT + 56, 8) == 0x539, f"{row['name']}: result marker")

    action_oracle = bytes.fromhex(row["rustActionHex"])
    require(preimage.startswith(action_oracle), f"{row['name']}: Rust action-wire oracle mismatch")
    expected_preimage = action_oracle + expected_suffix(row)
    require(expected_preimage.hex() == row["expectedPreimageHex"],
            f"{row['name']}: stored vector does not match independent suffix encoding")
    require(preimage == expected_preimage, f"{row['name']}: full preimage mismatch")
    require(tag.hex() == row["expectedTag"], f"{row['name']}: output tag mismatch")
    require(digest.hex() == row["expectedDigest"], f"{row['name']}: digest vector mismatch")
    require(digest == emu.keccak256(preimage), f"{row['name']}: independent Keccak mismatch")
    return {
        "name": row["name"],
        "instructionSteps": machine.steps,
        "updateCalls": len(updates),
        "preimageBytes": len(preimage),
        "tag": tag.hex(),
        "digest": digest.hex(),
        "checks": ["original update/final/permutation bytes", "Rust action-wire bytes",
                   "nonce/vault/expiry suffix", "expected digest", "independent Keccak"],
    }


def verify() -> dict:
    vectors = _strict_json_loads(VECTORS.read_text())
    require(vectors["targetSha256"] == emu.SHA256, "vector target digest")
    image = emu.load_image()
    rig = emu.Rig(image)
    rig.real_extra.update(HELPER_CLOSURE)
    rig.set_mode(False)  # Run original Keccak update/final/permutation bodies.
    rows = [run_case(rig, row) for row in vectors["cases"]]
    return {
        "targetSha256": emu.SHA256,
        "interpreter": "tools/action_wire_signing_digest_115.py::Rig",
        "spongeMode": "original target update/final/permutation instructions",
        "fixedHelperClosure": [hex(address) for address in HELPER_CLOSURE],
        "scope": vectors["claimLimit"],
        "vectors": rows,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true",
                        help="explicitly run the approved offline #115 instruction-emulation vectors")
    args = parser.parse_args()
    if not args.verify:
        parser.error("pass --verify to run the isolated offline instruction interpreter")
    print(json.dumps(verify(), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
