#!/usr/bin/env python3
"""RE-004 #3908: node #115 writes the TWAP-state quantities of its account response as `{:.10}` text with trailing
zeros trimmed. They do not reach the WireQty formatter 0x41c57f0 or a JSON number writer.

Static reading of the pinned ELF; the captured binary is never executed. The script checks the FDE extents, direct
call and tail-jump edges, RIP-relative references, RELATIVE slots and instruction bytes of the path:

  0x2b7d0a0 drains the TWAP map built from the 0x229c670 items (rsp+0x390) into a second map (rsp+0x430) with the
  L1Map insert 0x2dc6610 and stores that map at out+0x1c8 of its 0x248-byte result (boxed by 0x2a56420);
  0x2f13180 passes +0x1c8 to the `twapStates` wrapper 0x2f15e00 -> 0x2ebe9d0 -> 0x2eb29b0, which writes
  [[key, state], ...] with the state object writer 0x2ed8740;
  0x2ed8740 writes sz, executedSz and executedNtl with 0x2ebfd30 -> 0x2edf980 and stopPx with 0x2ec4170 -> 0x2edf980;
  0x2edf980 loads binary64 and quotes the String returned by 0x44a61d0 (through RELATIVE slot 0x64e5bd8);
  0x44a61d0 calls format_inner 0x141e3a0 with template 0x459898 and argument function 0x1688740, then trims.

The field tables of 0x2ed8740 and 0x2f13180 are regenerated from the decoded instructions. 0x44a61d0 is interpreted
from its entry with tools/x86_115.py; only its format_inner call is a hook, which checks the template, the argument
function and the binary64 bits and returns a chosen string. A reference compile with the pinned toolchain gives the
template bytes of `{:.10}` and its neighbours, and the sysroot libcore object gives
the bytes of `<f64 as Display>::fmt`, compared with 0x1688740 outside its relocation fields. The target's .comment
names the same compiler (rustc 1.95.0, 59807616e). format_inner itself is not compared: the target's 0x141e3a0 is 408
bytes and the sysroot object's is 422, so the target's copy was compiled again with the program (it is only the
callee that receives the template and the argument pair here).
"""
import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RECORDS = HERE / "records.json"
REFERENCE = HERE / "fmt_ref.rs"
TOOLCHAIN = "1.95.0"
WIRE_QTY = 0x41c57f0
TEXT, FORMAT, DISPLAY, TEMPLATE = 0x44a61d0, 0x141e3a0, 0x1688740, 0x459898
ALLOC, FREE = 0x6355830, 0x635de30

FUNCTIONS = {
    0x2a56420: "calls 0x2b7d0a0 twice with a stack out buffer and boxes 0x248 bytes",
    0x2b7d0a0: "builds both TWAP maps and stores the merged map at out+0x1c8",
    0x229c670: "iterator next producing (u64 key, 0x78-byte state) items",
    0x236d510: "Vec::from_iter over 0x229c670",
    0x23792e0: "second Vec, collected before the second 0x2dafe60",
    0x2dafe60: "sorts a Vec and builds an L1Map",
    0x2dc6610: "L1Map insert",
    0x2449d10: "B-tree IntoIter dying_next",
    0x2f13180: "struct serializer, +0x1c8 as twapStates",
    0x2f15e00: "twapStates field wrapper",
    0x2ebe9d0: "map field writer: key, then L1Map iterator",
    0x2eb29b0: "[[key, state], ...] writer",
    0x2eac1f0: "map key writer",
    0x2ed8740: "TWAP state object writer",
    0x2ed8f80: "trigger field wrapper",
    0x2ec33e0: "trigger value writer: null when the byte at +8 is 2",
    0x2ed89f0: "trigger object writer",
    0x2ec4170: "stopPx field writer",
    0x2ebfd30: "binary64 field writer",
    0x2ebf720: "integer field writer (minutes, timestamp) through the key writer 0x2eac1f0",
    0x2edf980: "binary64 value writer",
    0x2ecabd0: "JSON string escape",
    0x44a61d0: "binary64 to text",
    0x141e3a0: "alloc::fmt::format::format_inner",
    0x1688740: "<f64 as Display>::fmt",
    0x167bc20: "float_to_decimal_common_exact<f64>",
    0x167c040: "float_to_decimal_common_shortest<f64>",
    0x41c57f0: "WireQty decimal formatter (negative control)",
}

# (va, destination) for e8 calls and e9 tail jumps.
EDGES = [
    (0x2a56680, 0x2b7d0a0), (0x2a566fd, 0x2b7d0a0),
    (0x236d52f, 0x229c670), (0x236d6f6, 0x229c670),
    (0x2b7d539, 0x236d510), (0x2b7d549, 0x2dafe60),  # first map, out rsp+0x390
    (0x2b7e185, 0x23792e0), (0x2b7e19f, 0x2dafe60),  # second map, out rsp+0x430
    (0x2b7e41b, 0x2449d10), (0x2b7e545, 0x2dc6610),  # drain the first map into the second
    (0x2f13399, 0x2f15e00), (0x2f15e14, 0x2ebe9d0), (0x2ebeb32, 0x2eb29b0),
    (0x2eb2f12, 0x2eac1f0), (0x2eb2f48, 0x2ed8740),
    (0x2ed893d, 0x2ed8f80), (0x2ed8f94, 0x2ec33e0), (0x2ec34be, 0x2ed89f0), (0x2ed8962, 0x2ec4170),
    (0x2ebf7cc, 0x2eac1f0), (0x2ebfdea, 0x2edf980), (0x2ec4225, 0x2edf980), (0x2edf9c9, 0x2ecabd0),
    (0x168875d, 0x167c040), (0x168876f, 0x167bc20),
]

# (va, op, absolute address of the RIP-relative operand)
RIP = [
    (0x2f15e08, "lea", 0x6441a6),  # "twapStates"
    (0x2edf995, "calli", 0x64e5bd8),  # -> 0x44a61d0
    (0x44a61ea, "mov", 0x64e0a78),  # argument function -> 0x1688740
    (0x44a61f6, "lea", TEMPLATE),
    (0x44a6207, "calli", 0x64df6e8),  # -> format_inner 0x141e3a0
    (0x44a626d, "calli", 0x64df480),  # allocate the 3-byte "0.0"
    (0x44a62a3, "calli", 0x64df4a0),  # free the formatted buffer
    (0x2b7e93d, "calli", 0x64df508),  # memcpy of out+0x10..+0xb8
    (0x2a5668a, "calli", 0x64df480),  # allocate the 0x248-byte box
    (0x2a566ac, "calli", 0x64df508),  # memcpy of the out buffer into the box
]
SLOTS = {0x64e5bd8: TEXT, 0x64e0a78: DISPLAY, 0x64df6e8: FORMAT, 0x64df480: ALLOC, 0x64df4a0: FREE}
GLOB_DAT = {0x64df508: "memcpy"}

ANCHORS = [
    (0x2b7d0b7, "4889bc24e0020000"),  # mov [rsp+0x2e0],rdi | out pointer saved
    (0x2b7d53e, "488dbc2490030000"),  # lea rdi,[rsp+0x390] | first map out
    (0x2b7e18f, "488dbc2430040000"),  # lea rdi,[rsp+0x430] | second map out
    (0x2b7e25c, "488bbc2490030000"),  # mov rdi,[rsp+0x390] | first map word 0 for the drain
    (0x2b7e27c, "48b80000000000000080"),  # mov rax,i64::MIN | tree tag
    (0x2b7e388, "48c1e107"),  # shl rcx,7 | ring items of 128 bytes
    (0x2b7e38c, "488b2c0f"),  # mov rbp,[rdi+rcx] | key at item +0
    (0x2b7e390, "488b440f08"),  # mov rax,[rdi+rcx+8] | state word 0 at item +8
    (0x2b7e3f2, "4883f802"),  # cmp rax,2 | 2 is the None niche: end of the drain
    (0x2b7e439, "488b6cc108"),  # mov rbp,[rcx+rax*8+8] | tree key at node +8, stride 8
    (0x2b7e43e, "486bd078"),  # imul rdx,rax,0x78 | tree state stride 0x78
    (0x2b7e442, "488b441160"),  # mov rax,[rcx+rdx+0x60] | tree states at node +0x60
    (0x2b7e302, "4c8db42430040000"),  # lea r14,[rsp+0x430] | second map
    (0x2b7e53c, "4c89f6"),  # mov rsi,r14 | insert into the second map
    (0x2b7e70c, "0f10842430040000"),  # movups xmm0,[rsp+0x430]
    (0x2b7e714, "f30f6f8c2440040000"),  # movdqu xmm1,[rsp+0x440]
    (0x2b7e71d, "660f7f8c2470020000"),  # movdqa [rsp+0x270],xmm1
    (0x2b7e726, "0f29842460020000"),  # movaps [rsp+0x260],xmm0
    (0x2b7e76d, "488b9c24e0020000"),  # mov rbx,[rsp+0x2e0] | out
    (0x2b7e90c, "0f28842460020000"),  # movaps xmm0,[rsp+0x260]
    (0x2b7e914, "660f6f8c2470020000"),  # movdqa xmm1,[rsp+0x270]
    (0x2b7e91d, "0f1183c8010000"),  # movups [rbx+0x1c8],xmm0 | merged map words 0-1
    (0x2b7e924, "f30f7f8bd8010000"),  # movdqu [rbx+0x1d8],xmm1 | merged map words 2-3
    (0x2b7e92c, "488d7b10"),  # lea rdi,[rbx+0x10] | memcpy destination
    (0x2b7e938, "baa8000000"),  # mov edx,0xa8 | memcpy length
    (0x2b7ea16, "488b8424e0020000"),  # mov rax,[rsp+0x2e0] | returns out
    (0x2a5666e, "488dbc24b0000000"),  # lea rdi,[rsp+0xb0] | out buffer for 0x2b7d0a0
    (0x2a56685, "bf48020000"),  # mov edi,0x248 | box size
    (0x2a5669c, "488db424b0000000"),  # lea rsi,[rsp+0xb0] | memcpy source: the out buffer
    (0x2a566a4, "ba48020000"),  # mov edx,0x248 | memcpy length
    (0x2ec3486, "807b0802"),  # cmp byte [rbx+8],2 | trigger absent: null
    (0x2f1318e, "4889fb"),  # mov rbx,rdi | struct pointer
    (0x2f1338f, "488db3c8010000"),  # lea rsi,[rbx+0x1c8] | twapStates field
    (0x2f15e0f, "ba0a000000"),  # mov edx,10 | name length
    (0x2ebea79, "498b06"),  # mov rax,[r14] | map word 0
    (0x2ebea7f, "48f7d9"),  # neg rcx | overflows only for i64::MIN: tree
    (0x2ebeae1, "48c1e207"),  # shl rdx,7 | ring items of 128 bytes
    (0x2eb29e4, "48c1e807"),  # shr rax,7 | ring length from 128-byte items
    (0x2eb2a49, "498daf80000000"),  # lea rbp,[r15+0x80] | next ring item
    (0x2eb2a50, "498d4708"),  # lea rax,[r15+8] | ring state at item +8
    (0x2eb2d01, "4e8d3ce0"),  # lea r15,[rax+r12*8]
    (0x2eb2d05, "4983c708"),  # add r15,8 | tree key at node +8
    (0x2eb2d09, "496bcc78"),  # imul rcx,r12,0x78
    (0x2eb2d10, "4883c060"),  # add rax,0x60 | tree state at node +0x60
    (0x2eb2cdd, "488ba990050000"),  # mov rbp,[rcx+0x590] | edges at node +0x590
    (0x2eb2f01, "c604305b"),  # '[' before each pair
    (0x2eb2f2d, "c604302c"),  # ',' between key and state
    (0x2ed8760, "c604017b"),  # '{'
    (0x2ec4216, "803b00"),  # cmp byte [rbx],0 | stopPx absent
    (0x2ec421b, "4883c308"),  # add rbx,8 | stopPx binary64 at +8
    (0x2edf98c, "f20f1007"),  # movsd xmm0,[rdi] | binary64 load
    (0x2edf9b5, "c6043022"),  # '"'
    (0x2edf9db, "c6043022"),  # '"'
    (0x44a61da, "f20f11442420"),  # movsd [rsp+0x20],xmm0 | the argument
    (0x44a6220, "41807c06ff30"),  # cmp byte [r14+rax-1],'0'
    (0x44a6230, "4883f801"),  # cmp rax,1
    (0x44a6236, "6641817c06fe2e30"),  # cmp word [r14+rax-2],".0"
    (0x44a6244, "41807c06fe30"),  # cmp byte [r14+rax-2],'0'
    (0x44a6259, "4883f904"),  # cmp rcx,4 | after a non-'0' stop; cannot see "-0.0" (it ends in '0')
    (0x44a62be, "4883f904"),  # cmp rcx,4 | after a '.0' stop
    (0x44a625f, "41813e2d302e30"),  # cmp dword [r14],"-0.0"
    (0x44a6278, "c6400230"),  # mov byte [rax+2],'0'
    (0x44a627c, "66c700302e"),  # mov word [rax],"0."
    (0x44a62ab, "48c744241800000000"),  # mov qword [rsp+0x18],0 | "0" becomes empty
    (0x1688747, "8b7610"),  # mov esi,[rsi+0x10] | formatting options
    (0x168874a, "f7c600000010"),  # test esi,0x10000000 | precision present
    (0x1688768, "0fb75016"),  # movzx edx,word [rax+0x16] | precision
]

TWAP_FIELDS = [  # (name, offset, writer, wrapper)
    ("coin", 0x10, 0x2ec25a0, None), ("user", 0x60, 0x2ec45d0, None), ("side", 0x74, 0x2ebe5c0, None),
    ("sz", 0x38, 0x2ebfd30, None), ("executedSz", 0x40, 0x2ebfd30, None), ("executedNtl", 0x48, 0x2ebfd30, None),
    ("minutes", 0x50, 0x2ebf720, None), ("reduceOnly", 0x75, 0x2ebc090, None),
    ("randomize", 0x76, 0x2ebc090, None), ("timestamp", 0x58, 0x2ebf720, None),
    ("trigger", 0x28, 0x2ec33e0, 0x2ed8f80), ("stopPx", 0x0, 0x2ec4170, None),
]
REFERENCE_FUNCTIONS = {"p10": "{:.10}", "d10": "{:.10?}", "p9": "{:.9}", "w10": "{:10}", "plain": "{}"}
TRIM_INPUTS = ["1.5000000000", "2.0000000000", "-0.0000000000", "0.0000000000", "-2.5000000000", "123.4560000000",
               "0.0000000001", "-0.0000000001", "3.1400000000", "100000.0000000000", "NaN", "inf", "-inf", "",
               "0", "10", "100", "0.10", "5.0", "-0.0", "-0.00", "-1.0", "-0.0001", "1e-7"]


def require(condition, message):
    if not condition:
        raise SystemExit("verify: " + message)


def blob_at(image, va, size):
    off = image.offset(va)
    return bytes(image.blob[off:off + size])


def rows_of(image, start):
    s, e = image.exact_fde(start)
    require(s == start, "%#x starts an FDE" % start)
    return {r.va: r for r in x.decode_range(image, s, e)}, e


def glob_dat(image):
    dynsym, dynstr = image.named[".dynsym"], image.named[".dynstr"]
    names = {}
    for at, kind, _, sym in image.relocations():
        if kind == 6:
            name_at = struct.unpack_from("<I", image.blob, dynsym["offset"] + 24 * sym)[0]
            start = dynstr["offset"] + name_at
            names[at] = bytes(image.blob[start:image.blob.index(b"\0", start)]).decode()
    return names


def name_at(image, addr, size):
    return blob_at(image, addr, size).decode()


def wrapper(image, start):
    """A field wrapper: `cmp byte [rdi],0; jne; mov rcx,rsi; lea rsi,[rip+name]; mov edx,len; jmp writer`."""
    try:
        s, end = image.exact_fde(start)
    except x.EvidenceError:
        return None
    if s != start or end - start > 0x40:
        return None
    name = length = target = None
    for r in x.decode_range(image, s, end):
        if r.op == "lea" and r.a == ("r", 6) and r.b[1] is None:
            name = r.b[4]
        elif r.op == "mov" and r.a == ("r", 2) and r.b[0] == "i":
            length = r.b[1]
        elif r.op == "jmp" and not start <= r.target < end:
            target = r.target
    return (name_at(image, name, length), target) if None not in (name, length, target) else None


def fields(image, start):
    """Regenerate (name, offset, writer, wrapper) of a serde struct writer whose self pointer is rbx."""
    rows, _ = rows_of(image, start)
    out, off, name, length, wrap_off = [], None, None, None, None
    for va in sorted(rows):
        r = rows[va]
        if r.op == "lea" and r.a == ("r", 1) and r.b[:4] == ("m", 3, None, 1):
            off = r.b[4]
        elif r.op == "mov" and r.a == ("r", 1) and r.b == ("r", 3):
            off = 0
        elif r.op == "lea" and r.a == ("r", 6) and r.b[0] == "m" and r.b[1] is None:
            name = r.b[4]
        elif r.op == "lea" and r.a == ("r", 6) and r.b[:4] == ("m", 3, None, 1):
            wrap_off = r.b[4]
        elif r.op == "mov" and r.a == ("r", 2) and r.b[0] == "i":
            length = r.b[1]
        elif r.op == "call":
            wrapped = wrapper(image, r.target)
            if wrapped is not None:
                out.append((wrapped[0], wrap_off, wrapped[1], r.target))
            elif None not in (name, length, off):
                out.append((name_at(image, name, length), off, r.target, None))
            off = name = length = wrap_off = None
    return out


def static_checks(image):
    relative, imports = image.relative(), glob_dat(image)
    facts = {"fde": {}}
    for start in sorted(FUNCTIONS):
        s, e = image.exact_fde(start)
        require(s == start, "%#x starts an FDE" % start)
        facts["fde"][hex(s)] = [hex(e), e - s, hashlib.sha256(blob_at(image, s, e - s)).hexdigest()]
    for va, dest in EDGES:
        op = blob_at(image, va, 1)
        require(op in (b"\xe8", b"\xe9"), "call or jmp opcode at %#x" % va)
        require(va + 5 + struct.unpack("<i", blob_at(image, va + 1, 4))[0] == dest, "edge %#x -> %#x" % (va, dest))
    for va, op, addr in RIP:
        if op == "calli":  # ff 15 disp32; read from the bytes (0x2a56420 has a lock xadd the decoder lacks)
            require(blob_at(image, va, 2) == b"\xff\x15", "call [rip] at %#x" % va)
            require(va + 6 + struct.unpack("<i", blob_at(image, va + 2, 4))[0] == addr, "slot at %#x" % va)
            continue
        rows, _ = rows_of(image, image.fde(va)[0])
        r = rows[va]
        require(r.op == op and r.b[0] == "m" and r.b[1] is None and r.b[4] == addr, "rip %#x" % va)
    for slot, dest in SLOTS.items():
        require(relative.get(slot) == dest, "RELATIVE slot %#x -> %#x" % (slot, dest))
    for slot, name in GLOB_DAT.items():
        require(imports.get(slot) == name, "GLOB_DAT slot %#x is %s" % (slot, name))
    for va, want in ANCHORS:
        require(blob_at(image, va, len(want) // 2).hex() == want, "anchor %#x" % va)
    require(name_at(image, 0x6441a6, 10) == "twapStates", "twapStates name")

    twap = fields(image, 0x2ed8740)
    require([tuple(f) for f in twap] == TWAP_FIELDS, "TWAP state field table %s" % twap)
    trigger = [(n, w) for n, _, w, _ in fields(image, 0x2ed89f0)]
    require(trigger == [("px", 0x2ebfd30), ("above", 0x2ebc090)], "trigger object fields %s" % trigger)
    parent = fields(image, 0x2f13180)
    at_1c8 = [f for f in parent if f[1] == 0x1c8]
    require(at_1c8 == [("twapStates", 0x1c8, 0x2ebe9d0, 0x2f15e00)], "the +0x1c8 field is twapStates")

    # Out-pointer stores of 0x2b7d0a0 after the out pointer is reloaded into rbx; every serialized field of the
    # parent struct starts inside one of them, and the map stored at +0x1c8 is the second map (rsp+0x430).
    rows, _ = rows_of(image, 0x2b7d0a0)
    stores = sorted((r.a[4], r.width) for va, r in rows.items() if 0x2b7e76d < va < 0x2b7e970
                    and r.op.startswith("mov") and r.a[:4] == ("m", 3, None, 1))
    covered = [(d, d + w) for d, w in stores] + [(0x10, 0x10 + 0xa8)]
    for name, off, _, _ in parent:
        require(off is None or any(a <= off < b for a, b in covered), "field %s at %s is written" % (name, off))

    # No edge of the chain from the state writer to the text reaches WireQty.
    chain = {0x2ed8740, 0x2ebf720, 0x2ed8f80, 0x2ec33e0, 0x2ed89f0, 0x2ebfd30, 0x2ec4170, 0x2edf980, 0x44a61d0, 0x1688740}
    callees = {}
    for start in sorted(chain):
        rows, end = rows_of(image, start)
        found = set()
        for r in rows.values():
            if r.op == "call" or (r.op == "jmp" and not start <= r.target < end):
                found.add(r.target)
            if r.op in ("calli", "jmpi") and r.a[0] == "m" and r.a[1] is None:
                found.add(relative.get(r.a[4], imports.get(r.a[4], "slot %#x" % r.a[4])))
        require(WIRE_QTY not in found, "%#x reaches WireQty" % start)
        callees[hex(start)] = sorted(t if isinstance(t, str) else hex(t) for t in found)
    facts.update({
        "edges": {hex(v): hex(d) for v, d in EDGES}, "anchors": len(ANCHORS),
        "slots": {hex(s): hex(d) for s, d in SLOTS.items()}, "template": blob_at(image, TEMPLATE, 8).hex(),
        "twap_state_fields": [[n, hex(o), hex(w), hex(p) if p else None] for n, o, w, p in twap],
        "trigger_fields": [[n, hex(w)] for n, w in trigger],
        "parent_fields": [[n, hex(o) if o is not None else None, hex(w), hex(p) if p else None]
                          for n, o, w, p in parent],
        "parent_out_stores": [[hex(d), w] for d, w in stores], "chain_callees": callees})
    return facts


# ------------------------------------------------------------------ 0x44a61d0 from its entry

def trim(text):
    """Independent reading of 0x44a6215..0x44a62c4."""
    n = len(text)
    if n and text[-1] == "0":
        while True:
            if n == 1:
                n = 0
                break
            if text[n - 2:n] == ".0":
                break
            n -= 1
            if text[n - 1] != "0":
                break
    out = text[:n]
    return "0.0" if out == "-0.0" else out


# Byte patches of 0x44a61d0 (va -> byte). Each must change at least one trimmed result.
PATCHES = {
    "'.0' stop never matches (0x44a6236 imm '.' -> '/')": {0x44a623c: 0x2F},
    "'-0.0' kept (0x44a625f imm '-' -> '+')": {0x44a6262: 0x2B},
    "trim starts on a trailing '1' (0x44a6220 imm '0' -> '1')": {0x44a6225: 0x31},
    "'-0.0' length test after a '.0' stop (0x44a62be cmp rcx,4 -> cmp rcx,5)": {0x44a62c1: 0x05},
}


def interpret_text(image, patches=None):
    """0x44a61d0 from its entry on TRIM_INPUTS; with patches, the number of results that differ from trim()."""
    m = x.Machine(image, patches)
    m.memory.statics.update(SLOTS)
    m.real = frozenset({TEXT})
    mem, out_at, results = m.memory, x.HEAP_BASE + 0x100, []
    for j, text in enumerate(TRIM_INPUTS):
        mem.reset(0x10000)
        bits = struct.unpack("<Q", struct.pack("<d", -1.5 - j))[0]
        state = {"next": x.HEAP_BASE + 0x1000, "blocks": {}, "alloc": [], "free": [], "seen": None}

        def take(size):
            ptr = state["next"]
            state["next"] += (size + 15) & ~15
            state["blocks"][ptr] = size
            return ptr

        def fmt(mm):
            r = mm.regs
            arg, fn = mem.read(r[x.RDX], 8), mem.read(r[x.RDX] + 8, 8)
            state["seen"] = [hex(r[x.RSI]), hex(fn), mem.read(arg, 8) == bits]
            data = text.encode()
            ptr = take(len(data)) if data else 1
            if data:
                mem.put_bytes(ptr, data)
            for k, word in enumerate((len(data), ptr, len(data))):
                mem.write(r[x.RDI] + 8 * k, 8, word)
            mm.regs[x.RAX] = r[x.RDI]

        def alloc(mm):
            state["alloc"].append(mm.regs[x.RDI])
            mm.regs[x.RAX] = take(mm.regs[x.RDI])

        def free(mm):
            ptr = mm.regs[x.RDI]
            require(state["blocks"].pop(ptr, None) == mm.regs[x.RSI], "free of a block with its size")
            state["free"].append(mm.regs[x.RSI])

        m.slots = {FORMAT: fmt, ALLOC: alloc, FREE: free}
        m.xmm[0] = bits
        rax = m.run(TEXT, {x.RDI: out_at})
        require(rax == out_at, "returns the out pointer")
        require(state["seen"] == [hex(TEMPLATE), hex(DISPLAY), True], "format_inner arguments %s" % state["seen"])
        cap, ptr, length = (mem.read(out_at + 8 * k, 8) for k in range(3))
        got = mem.bytes_at(ptr, length).decode() if length else ""
        if patches:
            results.append(got != trim(text))
            continue
        require(got == trim(text), "trim of %r: native %r, reading %r" % (text, got, trim(text)))
        require(length == 0 or state["blocks"].get(ptr) == cap, "returned buffer is live with its capacity")
        results.append([text, got, state["alloc"], state["free"]])
    return sum(results) if patches else results


# ------------------------------------------------------------------ pinned-toolchain references

def llvm_bytes(body):
    out, j = bytearray(), 0
    while j < len(body):
        if body[j] == "\\":
            if j + 3 > len(body):
                raise ValueError('truncated escape')
            out.append(int(body[j + 1:j + 3], 16))
            j += 3
        else:
            out.append(ord(body[j]))
            j += 1
    return bytes(out)


def reference_templates():
    with tempfile.TemporaryDirectory() as tmp:
        ll = Path(tmp) / "fmt_ref.ll"
        subprocess.run(["rustc", "+" + TOOLCHAIN, "-C", "opt-level=3", "--crate-type=lib", "--emit=llvm-ir",
                        "-o", str(ll), str(REFERENCE)], check=True)
        text = ll.read_text()
    consts = dict(re.findall(r'^@(alloc_[0-9a-f]+) = private unnamed_addr constant \[\d+ x i8\] c"([^"]*)"', text,
                             re.M))
    found = {}
    for sym, body in re.findall(r"^define [^@]*@(\S+?)\(.*?\n(.*?)^}", text, re.M | re.S):
        head = re.match(r"_ZN7fmt_ref(\d+)", sym)
        if not head:
            continue
        name = sym[head.end():head.end() + int(head.group(1))]
        call = re.search(r"format_inner\(.*?@(alloc_[0-9a-f]+)", body)
        fn = re.search(r"store ptr @(_RNv\S+?), ptr", body)
        found[name] = [llvm_bytes(consts[call.group(1)]).hex(), fn.group(1)]
    require(sorted(found) == sorted(REFERENCE_FUNCTIONS), "reference functions %s" % sorted(found))
    return found


def elf_sections(data):
    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    size, count, names = struct.unpack_from("<HHH", data, 0x3a)
    heads = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + k * size) for k in range(count)]

    def name(off):
        at = heads[names][4] + off
        return data[at:data.index(b"\0", at)].decode()
    return [(name(h[0]),) + h for h in heads]


def sysroot_function(lib, pattern):
    """Bytes and relocations of the first `.text.<symbol>` section matching pattern in the sysroot rlib."""
    sysroot = subprocess.run(["rustc", "+" + TOOLCHAIN, "--print", "sysroot"], check=True, capture_output=True,
                             text=True).stdout.strip()
    rlibs = sorted((Path(sysroot) / "lib/rustlib/x86_64-unknown-linux-gnu/lib").glob(lib + "-*.rlib"))
    require(len(rlibs) == 1, "one %s rlib" % lib)
    members = subprocess.run(["ar", "t", str(rlibs[0])], check=True, capture_output=True, text=True).stdout.split()
    for member in members:
        if not member.endswith(".o"):
            continue
        data = subprocess.run(["ar", "p", str(rlibs[0]), member], check=True, capture_output=True).stdout
        secs = elf_sections(data)
        for k, sec in enumerate(secs):
            if not (sec[0].startswith(".text.") and re.fullmatch(pattern, sec[0][6:])):
                continue
            code = data[sec[5]:sec[5] + sec[6]]
            relocs = []
            for rel in secs:
                if rel[2] != 4 or rel[8] != k:
                    continue
                symtab = secs[rel[7]]
                strtab = secs[symtab[7]]
                for j in range(rel[6] // 24):
                    off, info, addend = struct.unpack_from("<QQq", data, rel[5] + 24 * j)
                    st_name, st_info, _, st_shndx = struct.unpack_from("<IBBH", data, symtab[5] + 24 * (info >> 32))
                    if st_info & 0xF == 3:
                        target = secs[st_shndx][0]
                    else:
                        at = strtab[5] + st_name
                        target = data[at:data.index(b"\0", at)].decode()
                    relocs.append((off, info & 0xFFFFFFFF, target, addend))
            return sec[0][6:], code, sorted(relocs)
    raise SystemExit("verify: no %s function matching %s" % (lib, pattern))


def identity(image, start, lib, pattern):
    symbol, code, relocs = sysroot_function(lib, pattern)
    s, e = image.exact_fde(start)
    native = blob_at(image, s, e - s)
    require(len(code) == len(native), "%#x size %d, reference %d" % (start, len(native), len(code)))
    mask = bytearray(len(code))
    pairs = []
    for off, kind, target, addend in relocs:
        require(kind in (2, 4, 9, 41, 42), "PC-relative 4-byte relocation kind %d" % kind)
        mask[off:off + 4] = b"\xff" * 4
        disp = struct.unpack_from("<i", native, off)[0]
        pairs.append([hex(off), kind, target, hex(start + off - addend + disp)])
    differ = [j for j in range(len(code)) if not mask[j] and code[j] != native[j]]
    require(not differ, "%#x differs from %s at %s" % (start, symbol, [hex(j) for j in differ[:8]]))
    return {"symbol": symbol, "bytes": len(code), "relocations": pairs,
            "masked_bytes": sum(1 for b in mask if b)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="compare with the committed records")
    args = parser.parse_args()
    image = x.load_image()
    require(hashlib.sha256(image.blob).hexdigest() == TARGET, "target digest")
    sec = image.named[".comment"]
    comment = bytes(image.blob[sec["offset"]:sec["offset"] + sec["size"]]).split(b"\0")[0].decode()
    require(comment == "rustc version %s (59807616e 2026-04-14)" % TOOLCHAIN, "compiler %s" % comment)
    facts = static_checks(image)
    trims = interpret_text(image)
    for patch in PATCHES.values():
        for at in patch:
            require(any(va <= at < va + len(w) // 2 for va, w in ANCHORS), "patch %#x inside an anchor" % at)
    controls = {name: interpret_text(image, patch) for name, patch in PATCHES.items()}
    require(all(controls.values()), "every patch changes a result: %s" % controls)
    templates = reference_templates()
    native = blob_at(image, TEMPLATE, 8).hex()
    require(templates["p10"][0] == native, "{:.10} template %s, native %s" % (templates["p10"][0], native))
    require(templates["d10"][0] == native and all(templates[k][0] != native for k in ("p9", "w10", "plain")),
            "only {:.10} and {:.10?} share the native template")
    require(templates["p10"][1].endswith("7Display3fmt") and templates["d10"][1].endswith("5Debug3fmt"),
            "{:.10} passes Display, {:.10?} passes Debug")
    display = identity(image, DISPLAY, "libcore", r"_RNvXs\w+_NtNtCs\w+_4core3fmt5floatdNtB\w+_7Display3fmt")
    records = {"target": TARGET, "toolchain": TOOLCHAIN, "static": facts, "trim": trims, "trim_controls": controls,
               "reference": {"templates": {REFERENCE_FUNCTIONS[k]: v for k, v in sorted(templates.items())},
                             "display": display}, "comment": comment}
    out = json.dumps(records, indent=1, sort_keys=True) + "\n"
    if args.check:
        require(RECORDS.read_text() == out, "records differ from the committed file")
        print("verify: committed records reproduced")
    else:
        RECORDS.write_text(out)
    print(json.dumps({"functions": len(facts["fde"]), "edges": len(EDGES), "anchors": len(ANCHORS),
                      "twap_state_fields": len(facts["twap_state_fields"]), "parent_fields": len(facts["parent_fields"]),
                      "trim_cases": len(trims), "trim_controls": controls, "template": native,
                      "display": display["symbol"],
                      "comment": comment}, indent=1))


if __name__ == "__main__":
    main()
