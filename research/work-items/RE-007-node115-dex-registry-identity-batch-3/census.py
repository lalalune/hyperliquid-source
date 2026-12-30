"""Static #3920 caller census. Run make fde-index first."""
from bisect import bisect_right
from collections import Counter, defaultdict
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-007-node115-dex-registry-closure"
sys.path.insert(0, str(BASE))
import verify as closure

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ELF = HERE.parents[2] / "artifacts/node/115/hl-node"
RECORDS = json.loads((BASE / "records.json").read_bytes())
DIRECT = {0x4201750, 0x42017D0, 0x446B2F0, 0x446B370, 0x446B3F0}
ASSET = {0x276D060, 0x5B00E50, 0x5B00EE0}
NAME = {0x446AF70, 0x446B070}
SCANS = {0x2C774C0, 0x560F890}
COLLECT = {0x2CF9FD0, 0x2CFA1E0}
IMAGE = ELF.read_bytes()
if hashlib.sha256(IMAGE).hexdigest() != SHA:
    raise ValueError("unexpected image")
SECTIONS = closure.parse_elf_sections(IMAGE)
FDE, ORDERED = closure.load_fde_index()
STARTS = [s for s, _ in ORDERED]


@lru_cache(None)
def disassemble(start):
    lines = subprocess.check_output([
        "objdump", "-d", "-Mintel", "--no-show-raw-insn",
        f"--start-address={start}", f"--stop-address={FDE[start]}", ELF
    ], text=True).splitlines()
    return {int(m[1], 16): m[2] for line in lines
            if (m := re.match(r"^\s*([0-9a-f]+):\s+(.+)$", line))}


def locations():
    ro, off, size = SECTIONS[".rodata"]
    dr, doff, dsize = SECTIONS[".data.rel.ro"]
    _, rela, length = SECTIONS[".rela.dyn"]
    for p in range(rela, rela + length, 24):
        va, kind, add = struct.unpack_from("<QQq", IMAGE, p)
        if kind != 8 or not (dr <= va <= dr+dsize-24 and ro <= add < ro+size):
            continue
        n, line, col = struct.unpack_from("<QII", IMAGE, doff+va-dr+8)
        if 4 < n < 256 and line and col and add+n <= ro+size:
            path = IMAGE[off+add-ro:off+add-ro+n]
            if path.startswith(b"l1/src/") and path.endswith(b".rs"):
                yield va, path.decode(), line, col


def references():
    paths = {va: (path, line, col) for va, path, line, col in locations()}
    keys = {int(row["va"],16) for row in RECORDS["locations"]}
    for row in RECORDS["dex_registry_location_fdes"]:
        start = int(row["start"], 16)
        if FDE[start] != int(row["end"], 16):
            raise ValueError("extent")
        refs = defaultdict(list)
        for pc, op in disassemble(start).items():
            if op.startswith("lea") and "[rip" in op and "#" in op:
                va = int(op.split("#")[1].split()[0], 16)
                if va in paths:
                    refs[va].append(hex(pc))
        if keys.intersection(refs) != {int(x, 16) for x in row["locations"]}:
            raise ValueError(hex(start))
        yield start, {k: v for k,v in refs.items() if k in keys}, sorted({
            paths[k][0][7:] for k in refs if k not in keys})


def calls():
    base, off, size = SECTIONS[".text"]
    targets = DIRECT | ASSET | NAME | SCANS | COLLECT
    for hit in re.finditer(rb"[\xe8\xe9]", IMAGE[off:off+size-4]):
        pc = base + hit.start()
        target = pc + 5 + struct.unpack_from("<i", IMAGE, off+hit.start()+1)[0]
        if target not in targets:
            continue
        index = bisect_right(STARTS, pc)-1
        if index < 0 or pc+5 > ORDERED[index][1]:
            continue
        start = STARTS[index]
        op = disassemble(start).get(pc, "")
        if re.match(rf"(call|jmp)\s+{target:x}\b", op):
            yield start, pc, target


def got_calls():
    _, rel, length = SECTIONS[".rela.dyn"]
    slots = {a: t for a, k, t in struct.iter_unpack("<QQq", IMAGE[rel:rel+length])
             if k == 8 and t in DIRECT | NAME | ASSET | SCANS | COLLECT}
    base, off, size = SECTIONS[".text"]
    for hit in re.finditer(rb"\xff[\x15\x25]", IMAGE[off:off+size-5]):
        pc = base + hit.start()
        slot = pc + 6 + struct.unpack_from("<i", IMAGE, off+hit.start()+2)[0]
        if slot not in slots:
            continue
        index = bisect_right(STARTS, pc)-1
        if index < 0 or pc+6 > ORDERED[index][1]:
            continue
        start = STARTS[index]
        op = disassemble(start).get(pc, "")
        if re.match(rf"(call|jmp)\s+.*\[rip.*# {slot:x}\b", op):
            yield start, pc, slots[slot], slot


def classify(start, others):
    if start in DIRECT:
        return "standalone-index"
    if start in NAME:
        return "standalone-name"
    if start in ASSET:
        return "by-asset"
    if start in SCANS:
        return "account-scan"
    if start in COLLECT:
        return "exchange-collect"
    # Checked outside callers from RE-007-node115-dex-registry-logic-byte-matches,
    # RE-001-i3920-hip3-check-and-subdeployers and existing book cursor windows.
    if start in {
        0x2753750, 0x2753A70, 0x2753B00, 0x2753ED0, 0x276E000, 0x276E0D0,
        0x276E1A0, 0x2A8B2E0, 0x2A8B370, 0x2BEE530, 0x2C68A80, 0x2C6ECB0,
        0x2C6EDC0, 0x54C9810, 0x54C9950, 0x55E9310, 0x55E93A0, 0x55E9DD0,
        0x55E9F00, 0x5AED090, 0x5AED180, 0x5AED6D0, 0x5AED760, 0x5AED7F0,
        0x5AED880, 0x5AEDF90, 0x5AEE050, 0x5B03A10, 0x5B03AE0,
    }:
        return "exchange-or-books"
    return "mixed-l1" if others else "unresolved"


def main():
    counts = Counter()
    sites = ["start\tend\trole\tlocation:sites\tother_l1_paths"]
    for start, refs, others in references():
        role = classify(start, others)
        counts[role] += 1
        sites.append("\t".join([hex(start), hex(FDE[start]), role, ";".join(
            f"{k:#x}:" + ",".join(v) for k,v in sorted(refs.items())), ",".join(others) or "-"]))
    edges = sorted([(*edge, 0) for edge in calls()] + list(got_calls()))
    rows = ["caller\tend\tsite\tbranch\tslot\ttarget"]
    for start, pc, dest, slot in edges:
        op = disassemble(start)[pc].split()[0]
        rows.append("\t".join([hex(start), hex(FDE[start]), hex(pc), op,
                               hex(slot) if slot else "", hex(dest)]))
    for name, lines in [("sites.tsv", sites), ("edges.tsv", rows)]:
        data = "\n".join(lines)+"\n"
        if sys.argv[1:] == ["--write"]:
            (HERE/name).write_text(data, encoding="utf-8")
        elif (HERE/name).read_text(encoding="utf-8") != data:
            raise ValueError("census drift: "+name)
    print(SHA, sum(counts.values()), dict(counts))
    print(len(edges), "edges from", len({e[0] for e in edges}), "FDEs",
          sum(bool(e[3]) for e in edges), "through slots")


if __name__ == "__main__":
    main()
