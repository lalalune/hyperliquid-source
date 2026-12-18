"""RE-010 #3914: identify each movable call using the target and fresh probe ELF."""
import re
import struct

import capstone

from byte_progress import digest, require
from linked_calls import LAYOUTS

# #115 address -> exact Rust symbol stem, linked size, raw prefix shared
# with #115 before the first differing instruction. Widths are NOT target
# extents. In particular, equal-size get/find specializations exist.
GET = "_ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$3get"
INSERT = "_ZN8indexmap3map4core25IndexMapCore$LT$K$C$V$GT$11insert_full"
DIRECT = {
    0x4716b00: (GET, 213, 0x6c),
    0x4716d90: (GET, 205, 0x6c),
    0x3ee6c20: ("_ZN9hashbrown3raw21RawTable$LT$T$C$A$GT$4find", 300, 0xdf),
    0x3ec6620: ("_ZN8indexmap3map4core19RefMut$LT$K$C$V$GT$13insert_unique", 1017, 0x3e),
    0x3eca380: (INSERT, 1023, 0x2a),
    0x3eccdb0: (INSERT, 1024, 0x2a),
    0x3eca790: (INSERT, 1145, 0x2b),
}
# Target GOT slot -> probe helper. Require the exact #115 addend as well.
INDIRECT = {
    0x64e0f70: (0x15ed960, "_ZN5found7seconds", 395),
    0x64e0f78: (0x162a9a0, "_ZN6chrono5naive4time9NaiveTime22overflowing_add_signed", 354),
    0x64e0aa0: (0x16290d0, "_ZN6chrono5naive4date9NaiveDate8add_days", 556),
    0x64df4c0: (0x1680cab, "_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup", 20),
}


def instructions(body):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    items = list(md.disasm(body, 0))
    require(sum(i.size for i in items) == len(body), "approval decode gap")
    return [i for i in items if i.mnemonic not in ("nop", "int3")
            and not (i.mnemonic == "xchg" and i.op_str == "ax, ax")]


def reference(start, native, archived, read, rela):
    """Pair by instruction ordinal because the named frame sizes differ."""
    original, _, sites = LAYOUTS[start]
    require(digest(archived) == original, "approval archive")
    calls = {}
    for t, p in zip(instructions(native), instructions(archived), strict=True):
        if p.address not in sites:
            continue
        op = bytes(p.bytes[:-4])
        require(p.mnemonic == t.mnemonic == "call" and t.bytes[:-4] == op
                and op in (b"\xe8", b"\xff\x15"), "approval opcode")
        dest = start + t.address + t.size + int.from_bytes(t.bytes[-4:], "little", signed=True)
        if op == b"\xe8":
            require(dest in DIRECT, "unknown target helper")
            stem, size, count = DIRECT[dest]
            prefix = read(dest, count)
            require(len(prefix) == count, "short helper")
        else:
            require(dest in INDIRECT, "unknown target slot")
            add, stem, size = INDIRECT[dest]
            require([(k, a) for slot, k, a in struct.iter_unpack("<QQq", rela)
                     if slot == dest] == [(8, add)], "node GOT")
            prefix = b""
        calls[p.address] = (op, dest, stem, size, prefix)
    require(tuple(calls) == sites, "approval sites")
    return calls


def resolve(calls, syms, read, secs, rela):
    """Find the destinations without consulting the fresh call operands."""
    text, = [s for s in secs if s["name"] == ".text"]
    got, = [s for s in secs if s["name"] == ".got"]
    entries = list(struct.iter_unpack("<QQq", rela))
    result = {}
    for pos, (op, dest, stem, size, prefix) in calls.items():
        suffix = r"17h[0-9a-f]{16}E" if stem.startswith("_ZN") else ""
        if dest == 0x3ee6c20:
            suffix += r"\.llvm\.[0-9]+"
        name = re.compile(re.escape(stem) + suffix)
        matches = [v for v, (symbol, width) in syms.items()
                   if size == width and name.fullmatch(symbol)
                   and text["address"] <= v <= text["address"] + text["size"] - width
                   and (not prefix or read(v, len(prefix)) == prefix)]
        require(len(matches) == 1, f"approval callee {dest:#x}")
        address, = matches
        if op == b"\xff\x15":
            slots = [v for v, k, a in entries if k == 8 and a == address
                     and got["address"] <= v <= got["address"] + got["size"] - 8 and v % 8 == 0]
            require(len(slots) == 1 and sum(v == slots[0] for v, _, _ in entries) == 1,
                    f"approval GOT {dest:#x}")
            address, = slots
        result[pos] = (len(op), address)
    return result


def check_fields(original, linked, va, resolved):
    """Check bytes including every opcode. Only exact rel32 values fit."""
    require(len(original) == len(linked), "approval extent")
    begin = 0
    changes = []
    for pos, (width, address) in resolved.items():
        field = pos + width
        end = field + 4
        require(linked[begin:field] == original[begin:field], "non-call byte or opcode")
        require(va + end + struct.unpack_from("<i", linked, field)[0] == address,
                f"approval call {pos:#x}")
        if original[field:end] != linked[field:end]:
            changes.append(pos)
        begin = end
    require(linked[begin:] == original[begin:], "approval tail")
    return changes


def check_link(original, linked, va, resolved):
    changes = check_fields(original, linked, va, resolved)
    # Preserve the full archived-to-fresh bijection, including fixed calls.
    before, after = {}, {}
    for i in instructions(original):
        if i.mnemonic != "call" or i.bytes[:-4] not in (b"\xe8", b"\xff\x15"):
            continue
        end = i.address + i.size
        a = end + struct.unpack_from("<i", original, end - 4)[0]
        b = end + struct.unpack_from("<i", linked, end - 4)[0]
        require(before.setdefault(a, b) == b and after.setdefault(b, a) == a,
                "split or merged call destinations")
    return changes
