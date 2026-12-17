"""Static #115 checks for reuse of two archived sets of BTreeMap candidates."""
from collections import Counter, defaultdict
from functools import cache
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import unwind_index
from fde_extents import eh_frame_records

if not __debug__:
    raise RuntimeError("assertions must be enabled")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Four map packet comparisons already owned elsewhere at 3446ea2fd3.
ALIASES = {0x515d960, 0x5161180, 0x5167fd0, 0x5168170}
PINS = {
    "map-layouts": "e1e3f5c7e00e36361200ac7cf9d96c257b11c14d2d79cc5367cc068d8674fab7",
    "tree-drops": "3e3f53b0bf40a57617513973c047c2612eb8809d10b2d75da9b1d0bf252b5786",
}


def digest(data):
    return sha256(data).hexdigest()


elf = (ROOT / "artifacts/node/115/hl-node").read_bytes()
assert digest(elf) == TARGET
sections, index = unwind_index(elf)
starts = {(r["start"], r["fde"]) for r in index}
frames = {r["start"]: r for r in eh_frame_records(elf, sections)[1]
          if (r["start"], r["fde"]) in starts}
sections = {s["name"]: s for s in sections}
rela = sections[".rela.dyn"]
relbytes = elf[rela["offset"]:rela["offset"] + rela["size"]]
got = {p: dest for p, info, dest in struct.iter_unpack("<QQq", relbytes) if info == 8}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def read(section, address, size):
    s = sections[section]
    delta = address - s["address"]
    assert 0 <= delta <= s["size"] - size
    offset = s["offset"] + delta
    return elf[offset:offset + size]


@cache
def body(start):
    return read(".text", start, frames[start]["end"] - start)


def decode(raw, start):
    insns = list(md.disasm(raw, start))
    assert sum(i.size for i in insns) == len(raw)
    return insns


@cache
def callee(start):
    # One level only, following the RE-005 displacement-only comparison.
    if start not in frames:
        read(".plt", start, 1)
        return ("plt", start)
    code = bytearray(body(start))
    for ins in decode(bytes(code), start):
        off = ins.address - start
        if ins.disp_offset and ins.modrm & 0xc7 == 5:
            assert ins.disp_size == 4
            p = off + ins.disp_offset
            code[p:p + 4] = bytes(4)
        if ins.size == 5 and ins.bytes[0] in (0xe8, 0xe9):
            code[off + 1:off + 5] = bytes(4)
    return ("text", bytes(code))


def operands(start, raw, fields):
    # Each compiler field is a rel32 call or a GOTPCREL call/load.
    insns = decode(raw, start)
    ends = {i.address + i.size - start: i for i in insns}
    for f in fields:
        j = f["offset"]
        ins = ends[j + 4]
        assert (f["width"], f["addend"]) == (4, -4)
        dest = start + j + 4 + struct.unpack_from("<i", raw, j)[0]
        if f["kind"] == 4:
            assert ins.bytes[0] == 0xe8 and ins.size == 5 and ins.operands[0].imm == dest
            yield (j, None, dest)
        else:
            assert f["kind"] == 9 and ins.disp_size == 4 and ins.modrm & 0xc7 == 5
            assert ins.address + ins.size + ins.disp == dest
            yield (j, dest, got[dest])


def agrees(src, raw, fields):
    mask = {j for f in fields for j in range(f["offset"], f["offset"] + 4)}
    assert len(mask) == 4 * len(fields) and not any(src[j] for j in mask)
    return all(x == y or j in mask for j, (x, y) in enumerate(zip(src, raw, strict=True)))


def audit(name, pin):
    packet = HERE.parents[1] / f"RE-002-node115-hashbrown-{name}-qualified"
    records = (packet / "records.json").read_bytes()
    assert digest(records) == pin
    data = json.loads(records)
    archive = (packet / "candidates.bin").read_bytes()
    copies = (packet / "bodies.bin").read_bytes()
    assert data["target_sha256"] == TARGET
    assert digest(archive) == data["candidates_sha256"]
    assert digest(copies) == data["bodies_sha256"]
    print(name, pin, digest(archive), digest(copies))
    skip = ALIASES if name == "map-layouts" else set()
    assert skip <= {r["start"] for r in data["records"]}
    groups = defaultdict(list)
    counts = Counter()
    for r in data["records"]:
        start = r["start"]
        if start in skip:
            continue
        f = frames[start]
        assert (r["end"], r["fde"], r["lsda"]) == (f["end"], f["fde"], f["lsda"])
        raw = body(start)
        assert digest(raw) == r["target_body_sha256"]
        off = r["source_offset"]
        src = copies[off:off + len(raw)]
        assert digest(src) == r["source_body_sha256"]
        fields = r["relocations"]
        assert agrees(src, raw, fields)
        equal = sum(x == y for x, y in zip(src, raw))
        assert equal == r["comparison"]["raw_equal_bytes"]
        assert not agrees(bytes([src[0] ^ 1]) + src[1:], raw, fields)
        for j in range(len(fields)):
            assert not agrees(src, raw, fields[:j] + fields[j + 1:])
        indices = tuple(r["compiler_indices"])
        assert indices and len(set(indices)) == len(indices)
        for j in indices:
            c = data["candidates"][j]
            assert c["relocations"] == fields and c["sha256"] == digest(src)
            assert archive[c["offset"]:c["offset"] + c["bytes"]] == src
            table = bytes.fromhex(c["exception_table"] or "")
            if table:
                assert read(".gcc_except_table", f["lsda"], len(table)) == table
            else:
                assert f["lsda"] is None
        refs = list(operands(start, raw, fields))
        assert refs == [(o["offset"], o["slot"], o["destination"]) for o in r["observed"]]
        assert start not in sites
        sites[start] = {j: dest for j, _, dest in refs}
        groups[indices].append((start, tuple(callee(dest) for _, _, dest in refs)))
        counts.update(rows=1, fields=len(fields), size=len(raw), equal=equal)
    # Distinct index lists do not compete for a candidate in either archive.
    assert sum(map(len, groups)) == len({i for key in groups for i in key})
    for key, entries in sorted(groups.items()):
        classes = defaultdict(list)
        for start, vector in entries:
            classes[vector].append(hex(start))
        sizes = sorted(map(len, classes.values()), reverse=True)
        gap = sum(sizes[len(key):])
        if gap:
            n = len(body(entries[0][0]))
            counts.update(groups=1, grouped=len(entries), gap=gap, gap_bytes=gap * n)
            print("indices", key, "extent", n, "gap", gap, "classes", list(classes.values()))
    print(name, dict(counts))
    print("rejected compiler corruptions", counts["rows"], "omitted fields", counts["fields"])
    return counts


def witness(left, right, offset, result):
    a, b = sites[left][offset], sites[right][offset]
    x, y = body(a), body(b)
    vx, vy = callee(a)[1], callee(b)[1]
    verdict = ("length" if len(x) != len(y) else "code" if vx != vy else
               "raw" if x == y else "displacement")
    assert verdict == result
    print("operand", offset, verdict)
    for outer, inner, raw in [(left, a, x), (right, b, y)]:
        print(hex(outer), body(outer)[offset - 1:offset + 4].hex(), hex(inner), len(raw), digest(raw))
    if verdict == "code":
        j = next(i for i in range(len(x)) if vx[i] != vy[i])
        assert j == 67
        for start, raw in [(a, x), (b, y)]:
            i = next(ins for ins in decode(raw, start) if ins.address == start + 64)
            assert i.mnemonic == "movzx" and i.disp_offset == 3
            print("first difference at +67", hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)


print("Linux x86-64 node #115", TARGET, "Capstone", capstone.__version__)
sites = {}
maps, drops = [audit(name, pin) for name, pin in PINS.items()]
assert (maps["rows"], maps["gap"], maps["gap_bytes"]) == (42, 9, 3562)
assert (drops["rows"], drops["gap"], drops["gap_bytes"]) == (63, 21, 2207)
witness(0x23a8190, 0x515b2d0, 208, "length")
witness(0x2431ed0, 0x51bb160, 66, "length")
witness(0x24356c0, 0x24357e0, 17, "code")
witness(0x24356c0, 0x51bfd50, 61, "displacement")
witness(0x23a8190, 0x515b2d0, 312, "raw")
