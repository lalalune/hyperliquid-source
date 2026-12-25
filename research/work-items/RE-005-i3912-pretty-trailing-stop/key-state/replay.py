"""Offline #115 trailingStop compound-state proof."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records, sections

if not __debug__:
    raise RuntimeError("requires assertions")
binary = Path("artifacts/node/115/hl-node")
data = binary.read_bytes()
sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert hashlib.sha256(data).hexdigest() == sha
print(sha, sys.version.split()[0], "capstone", cs.__version__)
secs = sections(data)


def read(va, n):
    s, = [s for s in secs if s["flags"] & 2 and s["type"] != 8
          and s["address"] <= va and va+n <= s["address"]+s["size"]]
    off = s["offset"] + va - s["address"]
    return data[off:off+n]


parent, opener, key = 0x46d4190, 0x471ba50, 0x4713ba0
frames = {f["start"]: f for f in eh_frame_records(data, secs)[1]
          if f["start"] in (parent, opener, key)}
rows = json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
raw = {}
for start in (parent, opener, key):
    f = frames[start]
    w, = [w for w in rows if w["target"] == "node115" and w["start"] == start]
    assert w["end"] == f["end"]
    raw[start] = read(start, f["end"]-start)
    h = hashlib.sha256(raw[start]).hexdigest()
    assert h == w["target_body_sha256"]
    print(w["id"], hex(start), hex(f["end"]), hex(f["fde"]), h)


def graph(body, start, choices, stops, milestones, forbidden, verbose):
    # Traverse both successors except for explicitly specialized branches.
    code = {i.address: i for i in md.disasm(body, start)}
    assert sum(i.size for i in code.values()) == len(body)
    todo, seen, exits = [(start, 0)], set(), set()
    while todo:
        pc, n = todo.pop()
        if (pc, n) in seen:
            continue
        seen.add((pc, n))
        assert pc not in forbidden
        i = code[pc]
        if pc in milestones:
            assert milestones[n:n+1] == [pc]
            n += 1
        if i.mnemonic == "ret":
            assert n == len(milestones)
            exits.add(pc)
            continue
        if pc in stops:
            assert i.mnemonic == "call"
            continue
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM
            if choices.get(pc, True):
                todo.append((i.operands[0].imm, n))
            if i.mnemonic == "jmp" or choices.get(pc, False):
                continue
        todo.append((pc+i.size, n))
    reachable = {pc for pc, _ in seen}
    assert set(choices) <= reachable and len(exits) == 1
    if verbose:
        print("reachable", len(reachable), "/", len(code), "exit", hex(exits.pop()))
        for pc, i in code.items():
            if start != parent or pc in milestones or pc in choices or "rsp" in i.op_str or i.mnemonic == "call":
                print("+" if pc in reachable else "-", f"{pc:x}", i.bytes.hex(), i.mnemonic, *([i.op_str] if i.op_str else []))
    return code


def audit(buf, verbose=False):
    # Key receives compound [0, first/subsequent]. Its saved pointer is
    # restored to rax. Only byte 1 changes, including on slow reserve paths.
    for first in (True, False):
        k = graph(buf[key], key, {0x4713bb1: False, 0x4713bd1: not first}, set(),
                  [0x4713bae, 0x4713bbb, 0x4713bcc, 0x4713be7 if first else 0x4713c0c,
                   0x4713ca1, 0x4713ca6, 0x4713cda], {0x4713d06}, verbose and first)
        if verbose:
            print("separator", "newline" if first else "comma newline", "state 00 02")
    assert [k[a].op_str for a in (0x4713bae, 0x4713bbb, 0x4713bcc, 0x4713ca1, 0x4713ca6)] == [
        "byte ptr [rdi], 1", "byte ptr [rdi + 1], 1", "qword ptr [rsp + 0x20], rdi",
        "rax, qword ptr [rsp + 0x20]", "byte ptr [rax + 1], 2"]
    assert [k[a].mnemonic for a in (0x4713bb1, 0x4713bd1)] == ["je", "jne"]
    assert k[0x4713be7].op_str.endswith(", 0xa") and k[0x4713c0c].op_str.endswith(", 0xa2c")
    # Six fields, 23-byte name. Overflow in the formatter is still possible.
    o = graph(buf[opener], opener, {0x471ba61: False, 0x471ba72: True,
              0x471bb1d: True, 0x471bba7: False}, {0x471bd5a},
              [0x471ba67, 0x471bad9, 0x471bae2, 0x471bae5, 0x471bb19, 0x471bb98,
               0x471bb9e, 0x471bba3, 0x471bc37, 0x471bc3c],
              {0x471bc51, 0x471bc59, 0x471bca4, 0x471bd46}, verbose)
    assert [o[a].mnemonic for a in (0x471ba61, 0x471ba72, 0x471bb1d, 0x471bba7)] == ["je","jne","jne","je"]
    assert [o[a].op_str for a in (0x471ba5d, 0x471ba67, 0x471ba6e, 0x471bad9,
            0x471bae2, 0x471bae5, 0x471bb19, 0x471bb98, 0x471bb9e, 0x471bba3,
            0x471bc37, 0x471bc3c)] == [
        "r8, -1", "rbx, rdi", "rcx, 0x1e", "word ptr [rbx], 0x100",
        "eax, byte ptr [rbx]", "byte ptr [rsp], al", "byte ptr [rsp], 1", "rdi, rsp",
        hex(key), "byte ptr [rsp], 1", "xmm0, xmmword ptr [rsp]", "xmmword ptr [rbx], xmm0"]
    calls = [parent+n for n in (120,273,443,603,773,1487)]
    choices = {0x46d41c4: True, 0x46d41ef: False, 0x46d44f8: False}
    choices.update({a+9: False for a in calls})
    p = graph(buf[parent], parent, choices, {0x46d4be8, 0x46d4bf5},
              [0x46d41b8, 0x46d41bd, 0x46d41e5, *calls, 0x46d481f, 0x46d4824],
              {0x46d41c6, 0x46d4835, 0x46d484f}, verbose)
    assert [p[a].op_str for a in (0x46d41a8,0x46d41ad,0x46d41b2,0x46d41b8,0x46d41bd,
            0x46d41c2,0x46d41e5,0x46d41ed)] == ["rdi, [rsp + 0x20]", "ecx, 0x17",
            "r8d, 6", hex(opener), "eax, byte ptr [rsp + 0x20]", "al, 2", "byte ptr [rsp], al", "al, 1"]
    assert p[0x46d41c4].mnemonic == p[0x46d41ef].mnemonic == p[0x46d44f8].mnemonic == "jne"
    assert p[0x46d4824].bytes.hex() == "31c0"
    for pc, name in zip(calls, b"asset isBuy sz reduceOnly retracement activationPx".split(), strict=True):
        va = pc-8+p[pc-15].disp
        assert read(va, len(name)) == name
        assert p[pc-8].op_str == "rdi, rsp" and p[pc-5].operands[1].imm == len(name)
        assert p[pc].mnemonic == "call" and p[pc].operands[0].imm == key
        assert p[pc+5].bytes.hex() == "803c2401"
        assert p[pc+9].mnemonic == "je" and p[pc+9].operands[0].imm == 0x46d484f
        if verbose:
            print(hex(pc), hex(va), name.hex(), name.decode(), "00 02 -> 00 02")


audit(raw, True)
for base, pc, byte in [(parent,0x46d41ae,30), (opener,0x471badc,1),
                       (key,0x4713ca8,0), (key,0x4713ca9,1),
                       (parent,0x46d4753,0), (parent,0x46d4769,0x85),
                       (parent,0x46d4824,0x09)]:
    changed = bytearray(raw[base])
    changed[pc-base] = byte
    try:
        audit({**raw, base: bytes(changed)})
    except AssertionError:
        print("rejected", hex(pc), hex(byte))
    else:
        raise RuntimeError(hex(pc))
