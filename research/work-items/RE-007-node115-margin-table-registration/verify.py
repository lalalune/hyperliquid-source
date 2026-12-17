#!/usr/bin/env python3
"""Verify RE-007-node115-margin-table-registration against the pinned node #115 ELF.

Static only. The target digest is authenticated first. Every record in
records.json is then re-derived (FDE extents, instruction boundaries, bytes,
Capstone text, RELATIVE slots, strings, data words, Display cases, nonzero-u8
vtables, call-site copy chains, whole-.text reference census, decoder
reachability) and compared. The predicates below and the Rust constant and
message bindings are checked independently of records.json. Corruption
controls apply in-memory overlays to a private copy; each must be rejected.
No target code is executed or emulated.
"""
import copy
import hashlib
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RUST = ROOT / "src/clearinghouse/src/margin_table_registration.rs"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


COLLECT = load("collect_115_margin_table_registration", HERE / "collect.py")
PIN = COLLECT.PIN

# Independent semantic predicates: VA -> exact Capstone (Intel) text.
PREDICATES = {
    # validator 0x469be20: order of checks and their results
    0x469BE47: "cmp rbp, 0xfb",
    0x469BE4E: "jb 0x469bea1",
    0x469BE83: "mov word ptr [r14], 0x16c",
    0x469BEAA: "cmp r13, 4",
    0x469BEAE: "jb 0x469bee4",
    0x469BECB: "mov word ptr [r14], 0x158",
    0x469BEE4: "test r13, r13",
    0x469BEE7: "je 0x469bf1e",
    0x469BF1E: "mov word ptr [r14], 0x16b",
    0x469BEE9: "movabs rcx, 0xccccccccccccccc",
    0x469BEF6: "cmp rax, rcx",
    0x469BEF9: "jae 0x469bf3c",
    0x469BF3C: "mov word ptr [r14], 0x154",
    0x469BEFB: "test rax, rax",
    0x469BEFE: "je 0x469bf4b",
    0x469BF00: "mov word ptr [r14], 0x16b",
    0x469BF4B: "movzx esi, byte ptr [r15 + 8]",
    0x469BF50: "cmp rsi, 0x33",
    0x469BF54: "jae 0x469c029",
    0x469C02D: "mov ax, 0x42",
    0x469BF5F: "cmp r13, 1",
    0x469BF63: "jne 0x469c036",
    0x469BF94: "xor r9d, r9d",
    0x469BF9C: "xor r8d, r8d",
    0x469BF9F: "xor edx, edx",
    0x469BFD9: "call 0x3cdd240",
    0x469BFF8: "mov qword ptr [r14 + 8], r12",
    0x469C011: "mov qword ptr [r14 + 0x40], rax",
    0x469C015: "mov word ptr [r14], 0x1a2",
    0x469C04C: "movabs rax, 0x38d7ea4c68000",
    0x469C05B: "cmp rdi, rax",
    0x469C05E: "jbe 0x469c0e7",
    0x469C1AA: "cmp rsi, rcx",
    0x469C1BF: "cmp sil, 0x33",
    0x469C1C3: "jae 0x469c3be",
    0x469C1C9: "cmp cl, byte ptr [rsp + 0x10]",
    0x469C1CD: "jae 0x469c3cc",
    0x469C1DC: "lea esi, [rax + rax]",
    0x469C202: "add esi, esi",
    0x469C228: "add rsi, qword ptr [rsp + 0x28]",
    0x469C233: "sub rsi, qword ptr [rsp + 0x40]",
    0x469C238: "jae 0x469c24b",
    0x469C249: "xor esi, esi",
    0x469C3A1: "cmovb rsi, rax",
    0x469C262: "cmp rdi, rax",
    0x469C27A: "cmp rdi, rax",
    0x469C27D: "jbe 0x469c286",
    0x469C28B: "cmp rdx, qword ptr [rsp + 0x20]",
    0x469C290: "jae 0x469c3e1",
    0x469C2F1: "call 0x3cdd240",
    0x469C30F: "add rsi, 0x10",
    0x469C373: "cmp rsi, r13",
    0x469C37C: "jmp 0x469bfa1",
    # tier-map insert and its search
    0x3CDD279: "cmp rax, 0x20",
    0x3CDD3E8: "cmp rsi, 0x40",
    0x455782C: "lea r10, [rsi + rsi*4]",
    0x4557830: "cmp qword ptr [rdi + r10*8], rcx",
    # custom-table insert 0x3c42880
    0x3C428A5: "mov cx, 0x17b",
    0x3C428A9: "cmp rax, 0x63",
    0x3C4291B: "lea r10, [rsi + 0x30]",
    0x3C42A27: "add rdx, 0x2c4",
    0x3C42A7B: "lea rdx, [rcx + rcx*8]",
    0x3C42A87: "mov r13d, dword ptr [rdx]",
    0x3C42A8A: "inc r13d",
    0x3C42A8D: "mov cx, 0x16d",
    0x3C42A91: "cmp r13d, 0x32",
    0x3C42A95: "jbe 0x3c428af",
    0x3C42AA9: "cmp rax, 0x20",
    0x3C42C57: "cmp rsi, 0x40",
    0x3C42D09: "mov dword ptr [rsp + 0x10], r13d",
    0x3C42D4B: "call 0x4549c40",
    0x3C4303D: "mov word ptr [rbx], 0x1a2",
    # resolver 0x3c43150
    0x3C4315D: "cmp edx, 0x32",
    0x3C43160: "jae 0x3c43191",
    0x3C43177: "shl r14, 5",
    0x3C4325D: "lea rcx, [rdx + rdx*8]",
    0x3C43265: "add rax, 8",
    0x3C43272: "lea rcx, [rax + 0x18]",
    0x3C43276: "mov rbx, qword ptr [rax + 0x38]",
    # seed 0x3c41b70 and clone 0x38b4cb0
    0x3C41BA4: "mov qword ptr [rsp + 0x10], 1",
    0x3C41BAD: "mov qword ptr [rsp + 0x18], 0",
    0x3C41BB6: "lea rax, [rip + 0x28ba373]",
    0x3C41BEA: "mov ecx, 0x32",
    0x3C41D08: "mov qword ptr [rsp + 0xd0], 0x32",
    0x3C41E87: "cmp rdx, 0x40",
    0x38B4DC0: "mov qword ptr [r14 + 0x38], rbp",
    # built-in initializer 0x38dfb50
    0x38DFBE6: "mov r15d, 1",
    0x38DFC66: "mov byte ptr [rsp + 0xa0], r15b",
    0x38DFC38: "cmp qword ptr [rsp + 0x10], 0xff",
    0x38E007B: "mov edx, 0x2000",
    # RawMarginTier.maxLeverage
    0x1F3153C: "call 0x1e23ec0",
    0x1F315BE: "call 0x1e23ec0",
    0x1F312C8: "mov byte ptr [rax + 8], r15b",
    0x1F31731: "xor r15d, r15d",
    0x2684DCC: "test bl, bl",
    0x2684DCE: "je 0x2684e0d",
    0x1E23FC0: "lea rcx, [rax - 0x100]",
    0x1E23FC7: "cmp rcx, -0x100",
    0x1E23FCE: "ja 0x1e23fec",
    0x1E23FDC: "lea rcx, [rax - 0x100]",
    0x1E23FE3: "cmp rcx, -0x100",
    0x1E23FEA: "jbe 0x1e24025",
    0x1E23FEC: "mov byte ptr [rbx + 1], al",
    0x26A14A2: "mov edx, 0xc",
    0x184FEB0: "cmp al, 9",
    0x18BE19D: "mov byte ptr [rbx], 6",
    0x30467BD: "mov byte ptr [rbx], 6",
    0x489230D: "mov byte ptr [rbx], 6",
    # Ok-tag tests at the registration sites
    0x28CF6CF: "cmp eax, 0x1a2",
    0x2C49D9C: "cmp eax, 0x1a2",
    0x38B47A1: "cmp eax, 0x1a2",
    0x538ECF3: "cmp eax, 0x1a2",
    0x5399B13: "cmp eax, 0x1a2",
    0x55AF15C: "cmp eax, 0x1a2",
    0x55B4E5C: "cmp eax, 0x1a2",
}

# Rust constants bound to target immediates: (constant, VA, immediate -> constant value)
BINDINGS = [
    ("MAX_DESCRIPTION_LEN", 0x469BE47, lambda v: v - 1),
    ("MAX_TIERS", 0x469BEAA, lambda v: v - 1),
    ("NTL_INPUT_LIMIT", 0x469BEE9, lambda v: v),
    ("NTL_INPUT_LIMIT", 0x469C03D, lambda v: v),
    ("NTL_INPUT_LIMIT", 0x469C19B, lambda v: v),
    ("NTL_INPUT_LIMIT", 0x469C258, lambda v: v),
    ("MAX_LOWER_BOUND", 0x469C04C, lambda v: v),
    ("MAX_LOWER_BOUND", 0x469C270, lambda v: v),
    ("MAX_TIER_LEVERAGE", 0x469BF50, lambda v: v - 1),
    ("MAX_TIER_LEVERAGE", 0x469C1BF, lambda v: v - 1),
    ("MAX_CUSTOM_TABLES", 0x3C428A9, lambda v: v + 1),
    ("SEED_TABLE_ID", 0x3C42A91, lambda v: v),
    ("SEED_TABLE_ID", 0x3C41BEA, lambda v: v),
    ("SEED_TABLE_ID", 0x3C4315D, lambda v: v),
    ("TREE_TO_FLAT_LEN", 0x3C42AA9, lambda v: v),
    ("TREE_TO_FLAT_LEN", 0x3CDD279, lambda v: v),
    ("FLAT_TO_TREE_LEN", 0x3C42C57, lambda v: v),
    ("FLAT_TO_TREE_LEN", 0x3CDD3E8, lambda v: v),
]
# Rust message constants bound to the validator's (lea, length) pairs.
MESSAGES = {
    "EMPTY_TIERS": (0x469BF24, 0x469BF2F),
    "FIRST_BOUND_NOT_ZERO": (0x469BF06, 0x469BF11),
    "MAX_NOT_DECREASING": (0x469C3D6, 0x469C3CC),
    "BOUND_NOT_INCREASING": (0x469C3E7, 0x469C3F2),
    "NTL_BOUND_TOO_LARGE": (0x469C068, 0x469C08B),
}


def require(condition, label):
    if not condition:
        raise ValueError(label)


def decode_one(image, md, va):
    row = next(iter(md.disasm(image.get(va, 15), va, count=1)), None)
    require(row is not None, f"decode {va:#x}")
    return row


def last_immediate(row):
    return int(row.op_str.split(",")[-1].strip(), 16)


def rust_items():
    text = RUST.read_text()
    numbers = {name: int(value.replace("_", ""), 0)
               for name, value in re.findall(r"pub const (\w+): (?:u8|u16|u32|u64|usize) = ([0-9A-Fa-fx_]+);", text)}
    strings = dict(re.findall(r'pub const (\w+): &str = "([^"]*)";', text))
    tags = {int(tag, 16) for tag in re.findall(r"Self::\w+(?:\(_\))? => (0x[0-9a-f]+),", text)}
    return numbers, strings, tags


def bind_rust(image, md):
    numbers, strings, tags = rust_items()
    for name, va, transform in BINDINGS:
        require(name in numbers, f"rust constant {name} missing")
        require(numbers[name] == transform(last_immediate(decode_one(image, md, va))), f"rust {name} vs {va:#x}")
    for name, (lea_va, len_va) in MESSAGES.items():
        target = COLLECT.target_of(decode_one(image, md, lea_va))
        length = last_immediate(decode_one(image, md, len_va))
        observed = image.get(target, length).decode()
        require(strings.get(name) == observed, f"rust {name} vs {target:#x}")
    require(tags == set(COLLECT.ANCHORS.DISPLAY), "rust error tags vs Display table")
    return {"constants": sorted({b[0] for b in BINDINGS}), "messages": sorted(MESSAGES), "tags": sorted(hex(t) for t in tags)}


def derive(data):
    image = COLLECT.Image(data)
    records = COLLECT.collect(image)
    md = COLLECT.decoder()
    for va, text in PREDICATES.items():
        row = decode_one(image, md, va)
        require(f"{row.mnemonic} {row.op_str}" == text, f"predicate {va:#x}: {text}")
    bad = COLLECT.problems(records)
    require(not bad, f"problems: {json.dumps(bad)[:300]}")
    records["rust"] = bind_rust(image, md)
    return records


def overlay(data, image, va, replacement):
    out = bytearray(data)
    start = image.offset(va)
    out[start:start + len(replacement)] = replacement
    return out


def reloc_addend_offset(data, image, slot):
    rela = next(s for s in image.sections if s["name"] == ".rela.dyn")
    for i in range(rela["size"] // 24):
        off, info, _ = struct.unpack_from("<QQq", data, rela["offset"] + 24 * i)
        if off == slot and info & 0xFFFFFFFF == 8:
            return rela["offset"] + 24 * i + 16
    raise KeyError(hex(slot))


def raw(data, offset, replacement):
    out = bytearray(data)
    out[offset:offset + len(replacement)] = replacement
    return out


def controls(data):
    image = COLLECT.Image(data)
    table_entry = image.offset(COLLECT.ANCHORS.DISPLAY_TABLE + 4 * 0x16B)
    shifted = struct.pack("<i", struct.unpack_from("<i", data, table_entry)[0] + 0x10)
    redirect = struct.pack("<i", 0x64E6B20 - (0x447F01B + 6))
    cases = {
        "description limit": lambda: overlay(data, image, 0x469BE47 + 3, b"\xfc"),
        "tier count limit": lambda: overlay(data, image, 0x469BEAA + 3, b"\x05"),
        "empty-tiers branch": lambda: overlay(data, image, 0x469BEE7, b"\x75"),
        "first-bound input limit": lambda: overlay(data, image, 0x469BEE9 + 2, b"\xcd"),
        "first bound must be zero": lambda: overlay(data, image, 0x469BEFE, b"\x75"),
        "first max-leverage limit": lambda: overlay(data, image, 0x469BF50 + 3, b"\x34"),
        "loop max-leverage limit": lambda: overlay(data, image, 0x469C1BF + 3, b"\x34"),
        "strictly decreasing max": lambda: overlay(data, image, 0x469C1CD + 1, b"\x87"),
        "strictly increasing bound": lambda: overlay(data, image, 0x469C290 + 1, b"\x87"),
        "bound limit 1e15": lambda: overlay(data, image, 0x469C04C + 2, b"\x01"),
        "deduction divisor": lambda: overlay(data, image, 0x469C1DC + 2, b"\x08"),
        "single-tier key": lambda: overlay(data, image, 0x469BF9F + 1, b"\xc2"),
        "Ok tag": lambda: overlay(data, image, 0x469C015 + 4, b"\xa3"),
        "metadata output offset": lambda: overlay(data, image, 0x469C011 + 3, b"\x48"),
        "tier-map flat limit": lambda: overlay(data, image, 0x3CDD3E8 + 3, b"\x41"),
        "custom-table count limit": lambda: overlay(data, image, 0x3C428A9 + 3, b"\x64"),
        "custom id floor": lambda: overlay(data, image, 0x3C42A91 + 3, b"\x33"),
        "custom id increment": lambda: overlay(data, image, 0x3C42A8A + 2, b"\xcd"),
        "custom tree-to-flat limit": lambda: overlay(data, image, 0x3C42AA9 + 3, b"\x21"),
        "resolver id split": lambda: overlay(data, image, 0x3C4315D + 2, b"\x33"),
        "resolver tier offset": lambda: overlay(data, image, 0x3C43272 + 3, b"\x20"),
        "resolver flat stride": lambda: overlay(data, image, 0x3C4325D + 3, b"\x92"),
        "seed key": lambda: overlay(data, image, 0x3C41BEA + 1, b"\x33"),
        "seed built-in row": lambda: overlay(data, image, 0x3C41BB6 + 3, b"\x93"),
        "built-in first index": lambda: overlay(data, image, 0x38DFBE6 + 2, b"\x02"),
        "empty deque constant": lambda: overlay(data, image, 0x458828, b"\x09"),
        "nonzero u64 range": lambda: overlay(data, image, 0x1E23FE3 + 3, b"\x01"),
        "nonzero expecting text": lambda: overlay(data, image, 0x94519F, b"9"),
        "JSON max-leverage offset": lambda: overlay(data, image, 0x1F312C8 + 3, b"\x09"),
        "byte-sequence error tag": lambda: overlay(data, image, 0x18BE19D + 2, b"\x09"),
        "site copy displacement": lambda: overlay(data, image, 0x28CF6DA + 5, b"\x30"),
        "site metadata base": lambda: overlay(data, image, 0x2C49D7A + 2, b"\x56"),
        "census: extra insert caller": lambda: overlay(data, image, 0x447F01B + 2, redirect),
        "validator slot relocation": lambda: raw(data, reloc_addend_offset(data, image, 0x64E6B18), struct.pack("<q", 0x469BE30)),
        "vtable fmt relocation": lambda: raw(data, reloc_addend_offset(data, image, 0x6435188), struct.pack("<q", 0x26A1680)),
        "display table tag 0x16b": lambda: raw(data, table_entry, shifted),
        "message bytes": lambda: overlay(data, image, 0x7DB2B0, b"X"),
        "element helper jump": lambda: overlay(data, image, 0x25D58B9, b"\xeb\x01\x90"),
        "constructor bypasses tag": lambda: overlay(data, image, 0x18BE143 + 1, b"\x5b"),
        "byte body Ok edge": lambda: overlay(data, image, 0x184FEB2, b"\x75"),
    }
    results = {}
    for name, build in cases.items():  # one mutated copy alive at a time
        try:
            derive(build())
        except (ValueError, KeyError, StopIteration) as error:
            results[name] = f"rejected: {str(error)[:160]}"
            continue
        raise SystemExit(f"corruption control accepted: {name}")
    return results


def strip(records):
    clean = copy.deepcopy(records)
    clean.pop("tools", None)
    return clean


def main():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(hashlib.sha256(data).hexdigest() == PIN, "target digest")
    fresh = derive(bytearray(data))
    committed = json.loads((HERE / "records.json").read_text())
    require(committed["target"]["sha256"] == PIN and committed["target"]["size"] == len(data), "record target")
    keys = ("fdes", "anchors", "slots", "strings", "constants", "display", "vtables", "copy_chains",
            "element_helpers", "constructors", "byte_bodies", "census", "reloc_census", "reach")
    for key in keys:
        require(committed[key] == json.loads(json.dumps(fresh[key])), f"records.json {key} drift")
    outcome = controls(bytearray(data))
    print(json.dumps({"target": PIN, "fdes": len(fresh["fdes"]), "anchors": len(fresh["anchors"]),
                      "predicates": len(PREDICATES), "slots": len(fresh["slots"]), "strings": len(fresh["strings"]),
                      "display_tags": [d["tag"] for d in fresh["display"]], "copy_chains": len(fresh["copy_chains"]),
                      "census": len(fresh["census"]) + len(fresh["reloc_census"]), "rust": fresh["rust"],
                      "controls": outcome}, indent=1))
    print(f"PASS: {len(outcome)} of {len(outcome)} corruption controls rejected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
