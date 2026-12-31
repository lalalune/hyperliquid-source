"""Rebuild aligned read-only inputs and PC32-referenced RocksDB/Snappy literals."""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
from io import BytesIO
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LINK = HERE.with_name("RE-002-node115-rocksdb-snappy-source-link")
sys.path[:0] = [str(ROOT/"tools"), str(LINK)]
import rebuild as db
import byte_progress as bp
from byte_progress import require, digest

INDEX = "research/data-windows.json"
SHARD = "research/data-windows/dep-native-libraries-rocksdb.json"
REPORT = (HERE / "records.json").relative_to(ROOT).as_posix()
SOURCE = (HERE / "compiled.bin").relative_to(ROOT).as_posix()
NODE = ROOT/"artifacts/node/115/hl-node"
BASE = 0x96c500


def disassemble(layout, rb, stop):
    command = ["objdump", "-dw", f"--start-address={layout['start']:#x}",
               f"--stop-address={layout['end']:#x}", NODE]
    starts, seen = set(), {}
    with subprocess.Popen(command, stdout=subprocess.PIPE) as proc:
        for line in proc.stdout:
            if b":\t" not in line:
                continue
            pc = int(line.split(b":")[0], 16)
            starts.add(pc)
            if b"(%rip)" not in line:
                continue
            m = re.search(rb"# ([0-9a-f]+) ", line)
            if m and rb <= int(m[1],16) < stop:
                seen[pc] = (int(m[1],16), bytes.fromhex(line.split(b"\t")[1].decode()))
    require(proc.returncode == 0, "objdump")
    return starts, seen


def pack(probe, objects, mapped, merged, placed, ro, rb, starts, seen):
    sections = sorted((va,u,i) for (u,i),va in mapped.items()
                      if objects[u].names[i].split(".")[:2] == ["", "rodata"])
    _, u, i = sections[0]
    anchor = objects[u].data(i)
    require(ro.count(anchor) == 1 and rb + ro.index(anchor) == BASE, "anchor")
    addr, n, _ = next(m for m in merged if m[2].endswith(".cst2)"))
    section = probe.get_section_by_name(".rodata")
    at = addr - section["sh_addr"]
    words = section.data()[at:at+n]
    block, records, targets = bytearray(), [], []
    padding = moved = wrong = 0
    for _, u, i in sorted(sections + [(addr, None, None)]):
        alignment = 2 if u is None else objects[u].sec[i][8]
        va = db.align(BASE+len(block), alignment)
        gap = va-BASE-len(block)
        block.extend(bytes(gap))
        padding += gap
        if u is None:
            name, raw, fields = ".rodata.cst2", words, []
        else:
            obj = objects[u]
            name, raw, fields = obj.names[i], obj.data(i), []
            for off, kind, (_, _, owner, value), add in obj.relocations(i):
                require(kind == 2 and (u, owner) in placed and raw[off:off+4] == bytes(4),
                        "source switch edge")
                fields.append((off, placed[u,owner]+value, add))
        data = db.prior.apply_pc32(raw, va, fields)
        bases = {}
        if fields:
            owners = {ref[2][2] for ref in obj.relocations(i)}
            for owner in owners:
                f = placed[u,owner]
                for off, kind, (_, _, target, value), add in obj.relocations(owner):
                    if target != i:
                        continue
                    require(kind == 2, "table PC32")
                    pc = f + off - 3
                    dest, ins = seen[pc]
                    sub = value + add + 4
                    require(len(ins) == 7 and ins[1] == 0x8d and ins[2] & 0xc7 == 5
                            and dest == va+sub and 0 <= sub < len(data) and sub % 4 == 0,
                            "validated switch base")
                    bases.setdefault(sub, []).append([hex(pc),ins.hex()])
            require(0 in bases, "missing start")
        cells = []
        for off, dest, add in fields:
            encoded, = struct.unpack_from("<i", data, off)
            sub = max(b for b in bases if b <= off)
            target = va + sub + encoded
            wrong += va + encoded not in starts
            moved += sub != 0
            require(target in starts, f"destination {va:#x}+{off} -> {target:#x}")
            cells.append([off, hex(dest), add, hex(target)])
            targets.append(target)
        block.extend(data)
        records.append([hex(va), len(data), gap, u, name, cells, bases])
    require(len(records) == 816 and len(targets) == 1022 and len(block) == 83842, "layout")
    print(len(records), "inputs,", padding, "alignment bytes,", len(targets), "PC32 cells", flush=True)
    print(moved, "cells using secondary bases,", wrong, "invalid starts using section base", flush=True)
    return bytes(block), records


def references(q, objects, reverse, pools, rb, stop, seen, windows, text):
    blob, base_va = text.data(), text["sh_addr"]
    linked = (LINK/"linked-code.bin").read_bytes()
    require(digest(linked) == q["code_sha256"], "code")
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    refs, direct = defaultdict(list), []
    for row in q["records"]:
        f, end, pos = row["start"], row["end"], row["offset"]
        b, = row["builds"]
        fields = [v for v in b["fields"] if rb <= v[3] < stop]
        if not fields:
            continue
        u, sec = reverse[f]
        obj = objects[u]
        reg = windows[f]
        code = linked[pos:pos+end-f]
        require(reg["end"] == end and reg["target_body_sha256"] == digest(code)
                and code == blob[f-base_va:end-base_va]
                and reg["source"]["body_sha256"] == digest(code)
                and digest(obj.data(sec)) == row["unlinked_sha256"], "registered consumer")
        rel = {r[0]: r for r in obj.relocations(sec)}
        for off, kind, _, a, add in fields:
            pc, = (p for p in range(f+off-7, f+off-1) if p in seen)
            dest, ins = seen[pc]
            i, = cs.disasm(ins, pc)
            require(i.disp_offset == f+off-pc and i.size == len(ins)
                    and i.address+i.size+i.disp == dest and ins == code[pc-f:pc-f+len(ins)]
                    and struct.unpack_from("<i",code,off)[0] == a + add - f - off,
                    "RIP displacement")
            _, typ, (_, _, owner, value), plus = rel[off]
            require(typ == kind and kind in (2,42) and plus == add, "RELA")
            ref = [hex(f), hex(pc), ins.hex(), hex(dest), off, add, kind]
            if BASE <= a < BASE+83842:
                direct.append([hex(a), *ref])
                continue
            flags, width = obj.sec[owner][2], obj.sec[owner][8]
            require(flags & 16 and kind == 2, "merge reference")
            strings = bool(flags & 32)
            source = obj.data(owner)
            start = value if strings else value-value%width
            finish = source.index(0,start)+1 if strings else start+width
            key = strings, width, source[start:finish]
            base = pools[key]
            require(a == base+value-start and base <= dest < base+finish-start, "source fragment")
            refs[key].append(ref)
    print(len(direct), "block references,", sum(map(len,refs.values())), "pool references", flush=True)
    return direct, refs


def main(directory, write):
    q = json.loads((LINK/"linked-comparison.json").read_bytes())
    db.check_lock()
    image = db.checked(NODE, db.prior.TARGET)
    print(db.prior.TARGET, "node #115", flush=True)
    require(q["target_sha256"] == db.prior.TARGET, "target")
    elf = db.ELFFile(BytesIO(image))
    section = elf.get_section_by_name(".rodata")
    rb, ro = section["sh_addr"], section.data()
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        probe, objects, mapped, merged = db.probe(directory.resolve(), Path(tmp))
    print(db.RDB, "librocksdb.a", flush=True)
    print(db.SNAPPY, "libsnappy.a", flush=True)
    frames = {r["start"]:r for r in db.prior.fde_extents(image)[1] if r["section"] == ".text"}
    placed, reverse, _ = db.linked_text(objects, mapped, db.read_censuses()[0], frames)
    starts, seen = disassemble(q["text_layout"], rb, rb+len(ro))
    block, sections = pack(probe, objects, mapped, merged, placed, ro, rb, starts, seen)
    require(digest(block) == q["sections"][".rodata"]["sha256"], "block hash")
    pools, classes = db.merge_addresses(probe, merged, ro, rb)
    require(classes == q["merge_classes"], "merge layout")
    windows = {r["start"]:r for r in bp.load_registry(ROOT,"research/byte-windows.json")["windows"]
               if r["target"] == "node115" and r.get("dependency") == "native-libraries"}
    direct, refs = references(q, objects, reverse, pools, rb, rb+len(ro), seen, windows,
                              elf.get_section_by_name(".text"))
    existing = sorted((r["address"], r["address"]+r["size"])
                      for r in bp.load_registry(ROOT, INDEX)["data_windows"]
                      if r["target"] == "node115" and r["evidence"] != REPORT)

    def overlaps(a, n):
        i = bisect_right(existing, (a+n-1, 1 << 64))
        return i > 0 and existing[i-1][1] > a

    rows, records, compiled = [], [], bytearray()

    def admit(a, data, label, basis):
        h, n = digest(data), len(data)
        pos = a-rb
        require(not overlaps(a, n) and 0 <= pos <= len(ro)-n and data == ro[pos:pos+n], "data")
        require(data != ro[pos-1:pos+n-1] and data != ro[pos+1:pos+n+1], "shift")
        for off in {0, n//2, n-1}:
            bad = bytearray(data)
            bad[off] ^= 1
            require(bp.compare_data(bad, data, [], {}, a)["raw_difference_offsets"] == [off],
                    "bit control")
        rows.append(dict(id=f"node115-rocksdb-{a:x}", target="node115", component="foundation",
                         dependency="native-libraries", section=".rodata", address=a, size=n,
                         target_body_sha256=h, source_kind="librocksdb-sys 0.11.0+8.1.1 GCC 13.3",
                         label=label, boundary_basis=basis, evidence=REPORT, relocations=None,
                         source=dict(path=SOURCE, encoding="binary", offset=len(compiled),
                                     length=n, body_sha256=h)))
        compiled.extend(data)

    # LLD pools the first .cst2 word with jemalloc. Verify it but give it no second credit.
    shared = 0x96dc38
    cut = shared-BASE
    require((shared, shared+2) in existing and block == ro[BASE-rb:BASE-rb+len(block)]
            and any(r[0] == hex(shared) and r[4] == ".rodata.cst2" for r in sections),
            "shared word and full block")
    admit(BASE, block[:cut], "RocksDB inputs before .cst2",
          "Ordered live sections through the first pooled word boundary")
    admit(shared+2, block[cut+2:], "RocksDB and Snappy after shared .cst2 word",
          "Remaining .cst2 words and aligned inputs through final section")
    rejected = Counter()
    for a, key in sorted((pools[k], k) for k in refs):
        strings, width, data = key
        n, pos = len(data), a-rb
        if BASE <= a < BASE+len(block):
            rejected["inline"] += 1
        elif overlaps(a, n):
            rejected["already registered"] += 1
        elif n < 2 or data in (ro[pos-1:pos+n-1], ro[pos+1:pos+n+1]):
            rejected["short or ambiguous"] += 1
        else:
            admit(a, data, f"RocksDB/Snappy merge unit at {a:#x}", "Complete SHF_MERGE unit with PC32 xref")
            records.append([hex(a), n, strings, width, refs[key]])
    print("excluded", dict(rejected), flush=True)
    print(len(records), "merge fragments,", len(compiled)-len(block)+2, "bytes", flush=True)
    print(len(rows), "windows,", len(compiled), "bytes", flush=True)
    print(digest(compiled), "compiled.bin", flush=True)
    report = (json.dumps(dict(target_sha256=db.prior.TARGET, rocksdb_sha256=db.RDB,
                              snappy_sha256=db.SNAPPY, sections=sections, block_refs=direct,
                              fragments=records), separators=(",", ":"))+"\n").encode()
    index = json.loads((ROOT / INDEX).read_bytes(), object_pairs_hook=bp.unique_object)
    require(index["targets"]["node115"]["sha256"] == db.prior.TARGET, "target")
    shard = dict(schema_version=1, windows=[], data_windows=rows)
    if write:
        (ROOT / SOURCE).write_bytes(compiled)
        (ROOT / REPORT).write_bytes(report)
        (ROOT / SHARD).write_text(json.dumps(shard, indent=2)+"\n")
        index["evidence_sha256"].update({SOURCE:digest(compiled), REPORT:digest(report)})
        if SHARD not in index.setdefault("shards", []):
            index["shards"].append(SHARD)
        (ROOT / INDEX).write_text(json.dumps(index, indent=2)+"\n")
    require((ROOT / SOURCE).read_bytes() == compiled and (ROOT / REPORT).read_bytes() == report
            and bp.load_registry(ROOT, SHARD) == shard and SHARD in index["shards"], "replay")
    components = json.loads((ROOT / "research/components.json").read_bytes())["components"]
    coverage = bp.load_coverage(ROOT, INDEX, components)
    checked = [r for r in coverage["data_windows"] if r["evidence"] == REPORT]
    require(len(checked) == len(rows) and all(r["raw_equal"] and not r["relocation_bytes"]
            for r in checked), "coverage")
    print("Raw equal without masks. Both shifts and selected bit flips rejected for every section.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    main(args.directory, args.register)
