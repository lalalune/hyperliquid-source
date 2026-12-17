#!/usr/bin/env python3
"""Verify RE-007-node115-update-leverage-margin-gate against the pinned node #115 ELF.

Static only. The original target digest is authenticated first; every record in
records.json is then re-derived (FDE extents, instruction boundaries, bytes,
Capstone text, RELATIVE slots, strings, error Display table) and compared, and
the semantic predicates below are checked independently of records.json.
Corruption controls apply in-memory byte overlays to a private copy and must
each be rejected. No target code is executed or emulated.
"""
import copy
import hashlib
import importlib.util
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


COLLECT = load("collect_115_update_leverage", HERE / "collect.py")
PIN = COLLECT.PIN

# Independent semantic predicates: VA -> exact Capstone (Intel) text.
PREDICATES = {
    0x1FEF26B: "test eax, eax",                      # NonZeroU32: zero test (U32 arm)
    0x1FEF26D: "jne 0x1fef336",                      # nonzero accepted
    0x2107016: "call 0x1fef1d0",                     # leverage decoded as NonZeroU32
    0x2107246: "test ecx, ecx",                      # missing leverage = 0 accumulator
    0x210724E: "mov dword ptr [r13 + 4], ecx",       # leverage at payload +0 (after the 4-byte Ok tag)
    0x25BFDA8: "mov ebp, dword ptr [rsi]",
    0x25BFE7B: "mov r9d, ebp",
    0x2C2CF74: "movabs rcx, 0x346dc5d63886594b",
    0x2C2D053: "imul rbp, r12, 0x510",
    0x447C7E1: "mov ebx, r9d",
    0x447C845: "cmp byte ptr [rdx + rax + 0x1c], 0",
    0x447C84C: "mov word ptr [r14], 0x47",
    0x447C8A1: "mov edx, dword ptr [rax + rcx + 0x18]",
    0x447C8D6: "mov eax, 3",
    0x447C995: "cmp ebx, eax",
    0x447C997: "jbe 0x447c9ad",
    0x447C999: "mov word ptr [r14], 0x46",
    0x447CA2F: "je 0x447cc4c",
    0x447CA52: "mov word ptr [r14], 0x48",
    0x447CA90: "mul qword ptr [rdx + rsi + 0x20]",
    0x447CA98: "movabs rdx, 0x7ffffffffffffffe",
    0x447CB62: "movzx eax, byte ptr [rdx + 0x18]",
    0x447CB6A: "cmp ebp, eax",
    0x447D095: "mov eax, 0x32",
    0x447D0A6: "mov word ptr [r14], 0x53",
    0x447CB7F: "cmp r14d, r12d",
    0x447CB85: "cmp ebp, r15d",
    0x447CBF3: "mov ecx, 2",
    0x447CC07: "js 0x447d0c5",
    0x447CC2B: "mov ecx, 1",
    0x447CC39: "js 0x447d11d",
    0x447D0F6: "mov word ptr [r14], 0x52",
    0x447D11D: "mov eax, 0x4a",
    0x447D122: "sub eax, r13d",
    0x447D006: "mov word ptr [r14], 0x1a2",
    0x420512B: "mov dword ptr [rax + 4], ebp",
    0x4205123: "mov dword ptr [rax + 0x38], r12d",
    0x4203271: "mov qword ptr [rax + 8], 0",
    0x448B847: "mov ecx, dword ptr [r12 + 4]",
    0x448B85A: "div ecx",
    0x448B884: "div rcx",
    0x38B5592: "movzx esi, byte ptr [rcx - 8]",
    0x38B5596: "add esi, esi",
    0x3BEB91B: "test rcx, rcx",
    0x447CB54: "call 0x3913c60",
    0x3913CDE: "lea r8, [rax - 1]",
    0x3913CE5: "shl rdx, 5",
    0x3913DEC: "add rdx, rcx",
    0x38B558B: "shl rcx, 5",
    0x38B558F: "add rcx, rax",
    0x3BEB7EB: "sub rax, rcx",
}


def require(condition, label):
    if not condition:
        raise ValueError(label)


def derive(data):
    image = COLLECT.Image(data)
    records = COLLECT.collect(image)
    md = COLLECT.decoder()
    for va, text in PREDICATES.items():
        row = next(iter(md.disasm(image.get(va, 15), va, count=1)), None)
        require(row is not None and f"{row.mnemonic} {row.op_str}" == text, f"predicate {va:#x}: {text}")
    require(all(a.get("boundary") for a in records["anchors"]), "anchor boundary")
    require(all(s["observed"] == s["expected"] for s in records["slots"]), "slot relocation")
    require(all(s["observed"] == s["text"] for s in records["strings"]), "string bytes")
    for d in records["display"]:
        require(d["observed_case"] == d["expected_case"], f"display case {d['tag']:#x}")
        require(d["observed_string"] == d["expected_string"], f"display string {d['tag']:#x}")
        require(d["observed_length"] == d["expected_length"], f"display length {d['tag']:#x}")
    for f in records["fdes"]:
        require(f["unwind_end"] == f["end"] and f["linear_decode_complete"], f"fde {f['name']}")
    require(records["arithmetic"]["div10000"]["exact_for_all_u64"], "division magic")
    # The division magic is also bound to the bytes of both splitter sites.
    for site in (0x447C7F7, 0x2C2CF74, 0x3BEB8B1):
        require(image.get(site + 2, 8) == struct.pack("<Q", 0x346DC5D63886594B), f"magic bytes {site:#x}")
    return records


def strip(records):
    clean = copy.deepcopy(records)
    clean.pop("tools", None)
    return clean


def overlay(data, image, va, replacement):
    out = bytearray(data)
    start = image.offset(va)
    out[start:start + len(replacement)] = replacement
    return out


def controls(data):
    image = COLLECT.Image(data)
    relocs_off = None
    rela = next(s for s in image.sections if s["name"] == ".rela.dyn")
    for i in range(rela["size"] // 24):
        off, info, addend = struct.unpack_from("<QQq", data, rela["offset"] + 24 * i)
        if off == 0x64E8BB0:
            relocs_off = rela["offset"] + 24 * i + 16
    table_entry = image.offset(0x7D8C1C + 4 * 0x46)
    cases = {
        "error 0x46 immediate": overlay(data, image, 0x447C999 + 4, b"\x47"),
        "first-tier comparison direction": overlay(data, image, 0x447C997, b"\x72"),
        "empty-table default": overlay(data, image, 0x447C8D6 + 1, b"\x04"),
        "tier fallback 50": overlay(data, image, 0x447D095 + 1, b"\x33"),
        "notional limit": overlay(data, image, 0x447CA98 + 2, b"\xfd"),
        "mode-2 selector": overlay(data, image, 0x447CBF3 + 1, b"\x03"),
        "mode-1 selector": overlay(data, image, 0x447CC2B + 1, b"\x04"),
        "negative-margin branch": overlay(data, image, 0x447CC39, b"\x79"),
        "cross/isolated tag base": overlay(data, image, 0x447D11D + 1, b"\x4b"),
        "Ok tag": overlay(data, image, 0x447D006 + 4, b"\xa3"),
        "clone leverage field": overlay(data, image, 0x420512B + 2, b"\x08"),
        "commit margin reset": overlay(data, image, 0x4203271 + 3, b"\x10"),
        "NonZeroU32 zero test": overlay(data, image, 0x1FEF26D, b"\x0f\x84"),
        "leverage payload offset": overlay(data, image, 0x210724E + 3, b"\x08"),
        "position-body divisor": overlay(data, image, 0x448B847 + 4, b"\x08"),
        "maintenance b offset": overlay(data, image, 0x38B5592 + 3, b"\xf0"),
        "division magic": overlay(data, image, 0x447C7F7 + 2, b"\x4c"),
        "display table tag 0x46": bytearray(data[:table_entry]) + struct.pack(
            "<i", struct.unpack_from("<i", data, table_entry)[0] + 0x1d) + bytearray(data[table_entry + 4:]),
        "string bytes": overlay(data, image, 0x7DC17C, b"X"),
        "BTree value stride": overlay(data, image, 0x3913CE5 + 3, b"\x06"),
        "slot relocation": bytearray(data[:relocs_off]) + struct.pack("<q", 0x3BEB710) + bytearray(data[relocs_off + 8:]),
    }
    results = {}
    for name, mutated in cases.items():
        try:
            derive(mutated)
        except (ValueError, KeyError, StopIteration) as error:
            results[name] = f"rejected: {error}"
            continue
        raise SystemExit(f"corruption control accepted: {name}")
    return results


def main():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(hashlib.sha256(data).hexdigest() == PIN, "target digest")
    fresh = derive(bytearray(data))
    committed = json.loads((HERE / "records.json").read_text())
    require(committed["target"]["sha256"] == PIN and committed["target"]["size"] == len(data), "record target")
    for key in ("fdes", "anchors", "slots", "strings", "display", "arithmetic"):
        require(committed[key] == json.loads(json.dumps(fresh[key])), f"records.json {key} drift")
    outcome = controls(bytearray(data))
    print(json.dumps({"target": PIN, "anchors": len(fresh["anchors"]), "predicates": len(PREDICATES),
                      "slots": len(fresh["slots"]), "strings": len(fresh["strings"]),
                      "display_tags": [hex(d["tag"]) for d in fresh["display"]],
                      "fdes": len(fresh["fdes"]), "controls": outcome}, indent=1))
    print("PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
