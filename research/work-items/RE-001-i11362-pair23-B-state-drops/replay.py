#!/usr/bin/env python3
"""MIT. Offline owner evidence for node 115. Run from repository root."""
import bisect
import csv
from functools import lru_cache
import gzip
import hashlib
import json
import mmap
from pathlib import Path
import re
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path("tools").resolve()))
from fde_extents import eh_frame_records, uleb

HERE = Path(__file__).resolve().parent
PROBE = Path("research/work-items/RE-002-node115-perpdex-owner-drop")
LEDGER = PROBE.parent / "RE-001-node115-function-owners/owners.tsv.gz"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LARGE, SMALL, INNER = 0x3d14c80, 0x3cf1010, 0x3d0c700
FAMILIES = {
    "ExchangeMisc": (415, 12, (0x302a250, 0x3d0daa0, 0x3f3cf40), (0x31050e0, 0x400cec0), 0x1de8, 0x3908),
    "ActionDelayer": (552, 6, (0x302a3f0, 0x3d0dc40, 0x3f3d0e0), (0x32ab7a0, 0x4030810), 0x25a0, 0x40c0),
    "CStaking": (1902, 26, (0x302a740, 0x3d0df30, 0x3f3d430), (0x31db850, 0x4004910), 0xd88, 0xd88),
}
PARENTS = (0x3007980, SMALL, 0x3f22170, LARGE)
FOCUS = {a for _, _, copies, *_ in FAMILIES.values() for a in copies} | {LARGE, INNER}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_target():
    with open("artifacts/node/115/hl-node", "rb") as stream:
        data = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ)
        assert sha(data) == DIGEST
        e = ELFFile(stream)
        text = e.get_section_by_name(".text")
        assert (text["sh_addr"], text["sh_offset"], text["sh_size"]) == (0x1419300, 0x1418300, 0x4fd7700)
        assert e.get_section_by_name(".data.rel.ro")["sh_offset"] == 0x63f1c20
        assert e.get_section_by_name(".data.rel.ro")["sh_addr"] == 0x63f3c20
        rel = {slot: target for slot, typ, target in struct.iter_unpack(
            "<QQq", e.get_section_by_name(".rela.dyn").data()) if typ == 8}
        plt = e.get_section_by_name(".rela.plt")
        sym = e.get_section(plt["sh_link"])
        assert data[0x63f0a50-4096:0x63f0a56-4096].hex() == "ff2522d70f00"
        assert any(r["r_offset"] == 0x64ee178 and r["r_info_type"] == 7 and
                   sym.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume" for r in plt.iter_relocations())
        _, frames = eh_frame_records(data)
        records = {r["start"]: r for r in frames}
        assert len(records) == len(frames) == 135313
        return data, rel, records


def lsda(start, ins):
    """Read LSDA call-site table, including cleanup destinations. No action-chain inference."""
    at = FDE[start]["lsda"]
    assert 0x16c2c0 <= at < 0x4303f4 and DATA[at:at+2] == b"\xff\x9b"
    _, i = uleb(DATA, at+2, 0x4303f4)
    assert DATA[i] == 1
    count, i = uleb(DATA, i+1, 0x4303f4)
    end = i + count
    rows = []
    boundaries = {x.address-start for x in ins}
    while i < end:
        row = []
        for _ in range(4):
            value, i = uleb(DATA, i, end)
            row.append(value)
        left, n, pad, _ = row
        assert left in boundaries and left+n <= FDE[start]["end"]-start and pad in boundaries
        rows.append(row)
    assert i == end and any(r[2] for r in rows)
    return {"raw": DATA[at:end].hex(), "ranges": rows}


def body(a):
    return DATA[a-4096:FDE[a]["end"]-4096]


def decoded(a):
    ins = list(MD.disasm(body(a), a))
    assert ins[-1].address + ins[-1].size == FDE[a]["end"]
    return ins


def analyze(a):
    ins = decoded(a)
    starts = {i.address for i in ins}
    normalized = bytearray(body(a))
    refs = []
    raw = []
    for i in ins:
        raw.append(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
        is_transfer = i.group(capstone.CS_GRP_CALL) or i.group(capstone.CS_GRP_JUMP)
        if i.disp_size == 4 and any(o.type == capstone.x86.X86_OP_MEM and
                                   o.mem.base == capstone.x86.X86_REG_RIP for o in i.operands):
            to = i.address+i.size+i.disp
            assert to in REL
            field = i.disp_offset
            kind = "slot"
        elif is_transfer and i.operands[0].type == capstone.x86.X86_OP_IMM:
            to = i.operands[0].imm
            if a <= to < FDE[a]["end"]:
                assert to in starts
                continue
            assert i.imm_size == 4 and (to in FDE or to == 0x63f0a50)
            field = i.imm_offset
            kind = "direct"
        elif is_transfer:
            refs.append([i.address-a, "dynamic", i.op_str, None])
            continue
        else:
            continue
        assert field + 4 == i.size
        off = i.address-a+field
        normalized[off:off+4] = bytes(4)
        refs.append([off, kind, hex(to), hex(REL[to]) if kind == "slot" else None])
    row = FDE[a]
    assert any(r[2] == "0x63f0a50" for r in refs)
    assert any(r[2] == "0x64df4a0" for r in refs)
    assert any(r[2] == "0x64df4c0" for r in refs)
    return {"fde": row, "bytes": len(body(a)), "sha256": sha(body(a)), "normalized": sha(normalized),
            "references": refs, "lsda": lsda(a, ins), "instructions": raw}


def incoming():
    # Enumerate every possible E8/E9 rel32 targeting one of the entries.
    # Decode from the containing FDE to reject matching bytes inside operands.
    starts = sorted(FDE)
    hits = {a: [] for a in FOCUS}
    rejected = []
    for m in re.compile(rb"[\xe8\xe9]").finditer(DATA, 0x1418300, 0x1418300+0x4fd7700-4):
        va = m.start()+4096
        dest = va+5+struct.unpack_from("<i", DATA, m.start()+1)[0]
        if dest not in FOCUS:
            continue
        a = starts[bisect.bisect_right(starts, va)-1]
        if va+5 > FDE[a]["end"]:
            rejected.append([va, "outside"])
            continue
        dis = list(MD.disasm_lite(body(a), a))
        assert dis[-1][0]+dis[-1][1] == FDE[a]["end"]
        k = next((k for k, row in enumerate(dis) if row[0] == va), None)
        if k is None:
            rejected.append([va, "interior"])
            continue
        _, length, op, operand = dis[k]
        assert length == 5 and op in ("jmp", "call") and int(operand, 16) == dest
        left = dis[max(k-2, 0)][0]
        hits[dest].append([hex(a), hex(va), op, DATA[left-4096:va+5-4096].hex(), dis[max(k-2, 0):k]])
    assert all(hits.values())
    return hits, rejected


def derive(decoder, name, n):
    text = f"struct {name} with {n} elements".encode()
    for i in decoded(decoder):
        if i.mnemonic != "lea" or i.operands[1].mem.base != capstone.x86.X86_REG_RIP:
            continue
        slot = i.address+i.size+i.disp
        addr = REL.get(slot)
        if not addr or DATA[addr:addr+len(text)] != text:
            continue
        size = struct.unpack_from("<Q", DATA, slot+8-8192)[0]
        assert size == len(text)
        return [hex(i.address), i.bytes.hex(), hex(slot), hex(addr), size, text.decode()]
    raise AssertionError(hex(decoder))


@lru_cache(maxsize=4)
def parent_paths(parent):
    ins = decoded(parent)
    edges = {}
    for i in ins:
        successors = []
        if i.mnemonic not in ("ret", "jmp", "int3", "ud2") and i.address+i.size < FDE[parent]["end"]:
            successors.append(i.address+i.size)
        if i.group(capstone.CS_GRP_JUMP):
            target = i.operands[0]
            if target.type == capstone.x86.X86_OP_IMM and parent <= target.imm < FDE[parent]["end"]:
                successors.append(target.imm)
        edges[i.address] = successors

    def walk(todo):
        seen = set()
        while todo:
            pc = todo.pop()
            if pc not in seen:
                seen.add(pc)
                todo.extend(edges[pc])
        return seen

    exception = lsda(parent, ins)
    pads = [parent+r[2] for r in exception["ranges"] if r[2]]
    return walk([parent]), walk(pads), exception


def paired(hits, parent, child, offset):
    direct = [r for r in hits[child] if int(r[0], 16) == parent]
    assert len(direct) == 2
    for record in direct:
        _, _, op, operand = record[-1][-1]
        assert op == "lea" and operand == f"rdi, [rbp + {offset:#x}]"
    normal, unwind, _ = parent_paths(parent)
    first, second = (int(r[1], 16) for r in direct)
    assert first in normal and first not in unwind
    assert second in unwind and second not in normal
    return [r[1] for r in direct]


def compare(rows):
    candidate = json.loads((HERE / "compiled.json").read_text())
    reference = json.loads((PROBE / "records.json").read_text())
    assert reference["target_sha256"] == DIGEST
    [smaller] = [e for e in reference["records"] if e["start"] == SMALL]
    original = body(LARGE)
    compiled = bytes.fromhex(candidate["bytes"])
    assert len(original) == len(compiled) == 3627
    fields = candidate["fields"]
    refs = [r for r in rows[LARGE]["references"] if r[1] != "dynamic"]
    assert len(refs) == len(fields) == len(smaller["resolution"]) == len(smaller["relocations"]) == 95
    fitted = bytearray(compiled)
    changed = []
    masks = set()
    for (off, typ, addend, sym), (k, kind, address, _), old, rec in zip(
            fields, refs, smaller["resolution"], smaller["relocations"], strict=True):
        assert off == old["offset"] == k and addend == -4
        assert rec == {"offset": off, "width": 4, "kind": typ, "addend": -4}
        assert typ == (4 if kind == "direct" else 9)
        assert off not in masks and compiled[off:off+4] == bytes(4)
        masks.update(range(off, off+4))
        destination = int(address, 16)
        sibling = SMALL+off+4+struct.unpack_from("<i", body(SMALL), off)[0]
        assert sibling == old["field_target"]
        if destination != sibling:
            assert old["symbol"] == "n115_2ac2800" and sym == "n115_2ab4180"
            assert sibling == 0x3d13650 and destination == INNER
            changed.append(off)
        else:
            assert old["symbol"] == re.sub(r"\.llvm\.[0-9]+$", "", sym)
        struct.pack_into("<i", fitted, off, destination + addend - (LARGE+off))
    assert len(masks) == 380 and changed == [1144, 3410]
    # These are observed bindings, not a claim of independently linked helper code.
    assert fitted == original
    assert all((original[:i]+bytes([original[i] ^ 1])+original[i+1:]) != fitted for i in range(len(original)))
    assert original[:-1] != fitted and original+b"\0" != fitted
    assert body(SMALL) != fitted
    nonfields = [i for i in range(3627) if i not in masks]
    assert all(original[k] == compiled[k] for k in nonfields)
    return {"raw_equal_bytes": sum(x == y for x, y in zip(original, compiled)),
            "unmasked_bytes": len(nonfields), "normalized_body_equal": True,
            "sibling_destinations_equal": 93, "changed_field_offsets": changed,
            "compiled_body_sha256": sha(compiled), "placed_body_sha256": sha(fitted),
            "single_bit_controls": len(original), "extent_controls": 2, "smaller_variant_control": 1}


def record():
    hits, rejected = incoming()
    rows = {a: analyze(a) for a in sorted(FOCUS)}
    owners = {LARGE: "large state", INNER: "large state field +0x1108"}
    anchors = {}
    for name, (nbytes, count, copies, decoders, short, long) in FAMILIES.items():
        assert all(len(body(a)) == nbytes for a in copies)
        assert len({rows[a]["normalized"] for a in copies}) == 1
        assert len({rows[a]["lsda"]["raw"] for a in copies}) == 1
        assert len({tuple((k, kind) for k, kind, *_ in rows[a]["references"]) for a in copies}) == 1
        anchors[name] = {"decoder_references": {}, "parent_pairs": {}}
        for d, child in zip(decoders, (copies[0], copies[2])):
            anchors[name]["decoder_references"][hex(d)] = derive(d, name, count)
            assert any(x[0] == hex(d) for x in hits[child])
        for parent, child in zip(PARENTS, (*copies, copies[1])):
            offset = long if parent == LARGE else short
            pair = paired(hits, parent, child, offset)
            anchors[name]["parent_pairs"][hex(parent)] = [hex(offset), hex(child), pair]
        owners.update(dict.fromkeys(copies, name))
    anchors["large field +0x1108"] = paired(hits, LARGE, INNER, 0x1108)
    assert any(r[0] == "0x3d13b10" for r in hits[LARGE])
    box = decoded(0x3d13b10)
    assert sum(i.op_str == "esi, 0x42c8" for i in box) == 2
    assert sum(i.mnemonic in ("call", "jmp") and i.address + i.size + i.disp == 0x64df4a0 for i in box) == 2
    assert REL[0x64df4a0] == 0x635de30 and REL[0x64df4c0] == 0x1680cab
    with gzip.open(LEDGER, "rt") as stream:
        history = {int(r["start_va"], 16): r for r in csv.DictReader(stream, delimiter="\t")
                   if int(r["start_va"], 16) in FOCUS}
    assert set(history) == FOCUS
    for a, item in history.items():
        assert item["class"] == "unknown" and item["compared"] == "0"
        assert int(item["end_va"], 16) == FDE[a]["end"]
    lines = ["start_va\tend_va\tbytes\tprevious_class\tproposed_owner\trole_inference\tcriteria\tdirect_entries"]
    for a in sorted(FOCUS):
        basis = "decoder + cleanup + paired parent fields"
        if a == LARGE:
            basis = "ThinLTO drop_in_place + sized box release"
        elif a == INNER:
            basis = "paired parent field + repeated releases + unwind"
        lines.append(f"{a:#x}\t{FDE[a]['end']:#x}\t{len(body(a))}\tunknown\tsysroot:core\t"
                     f"{owners[a]}\t{basis}\t{len(hits[a])}")
    hosts = {int(r[0], 16) for records in hits.values() for r in records}
    info = {"target": DIGEST, "captured_execution": False, "fde_count": len(FDE),
            "owner_inputs": [history[a] for a in sorted(history)],
            "frames": {hex(a): row for a, row in rows.items()},
            "callers": {hex(a): {"fde": FDE[a], "sha256": sha(body(a))} for a in sorted(hosts)},
            "entry_sites": {hex(a): hits[a] for a in sorted(hits)}, "rejected": rejected,
            "typed_parents": anchors, "parent_lsda": {hex(p): parent_paths(p)[2] for p in PARENTS}, "box_release_hex": body(0x3d13b10).hex(),
            "probe": compare(rows), "functions": len(FOCUS), "bytes": sum(len(body(a)) for a in FOCUS),
            "decoded_direct_sites": sum(map(len, hits.values())), "caller_count": len(hosts)}
    print("RE-001-i11362-pair23-B-state-drops", DIGEST)
    print({k: info[k] for k in ("functions", "bytes", "decoded_direct_sites", "caller_count", "probe")})
    return {"observations.json": json.dumps(info, indent=1)+"\n", "proposed-owners.tsv": "\n".join(lines)+"\n"}


if __name__ == "__main__":
    if not __debug__ or sys.argv[1:] not in ([], ["--record"]):
        raise SystemExit("Use python3 -B replay.py [--record] with assertions enabled")
    DATA, REL, FDE = read_target()
    for name, text in record().items():
        if sys.argv[1:]:
            (HERE / name).write_text(text)
        assert (HERE / name).read_text() == text, name
        print(sha(text.encode()), name)
