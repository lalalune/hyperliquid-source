"""Follow the seven JSON boundaries in the linked MainOrHip3 build."""
import io
import json
from pathlib import Path
import runpy
import sys
import struct

V = runpy.run_path("research/work-items/RE-010-dex-hip3-json-link/verify.py")
from tree import ELFFile, bp, digest, read, require, eh_frame_records, unwind
J, resolve = V["J"], V["resolve"]
DROP = J["DROP"]


def place(node, syms, defs, records):
    # Freeze placements before consulting the target, using the disjoint
    # alias and location analysis from RE-002. No field copied from node.
    path = V["ITEMS"]/"RE-002-node115-memchr-link/linked-comparison.json"
    require(digest(path.read_bytes()) == "57122d197fcfddc33ded0c1d46eca62928acb0ea5dcfbb007932b581b0d235eb", "basis")
    prior = json.loads(path.read_text())
    require(prior["target_sha256"] == J["HIGH"]["SHA"], "placement target")
    results = {}
    total = 0
    for ref in prior["records"]:
        key = "0x"+ref["id"].rsplit("-", 1)[1]
        va = int(key, 16)
        rec = records[key]
        y, = [s for s in syms if DROP["canonical"](s.name) == rec["role"]]
        (obj, text, _), = defs[y.name]
        buf = text.data()
        require(digest(buf) == ref["unlinked_sha256"] == rec["source"], "template")
        out = bytearray(buf)
        shifted = bytearray(buf)
        for (r, _), row in zip(V["fields"](obj, text), ref["fields"], strict=True):
            i = r["offset"]
            require(row["basis"] == "direct" and r["kind"] == row["kind"] and i == row["offset"]
                    and r["addend"] == row["addend"] == -4 and buf[i:i+4] == bytes(4), "RELA")
            disp = row["destination"]+r["addend"]-(va+i)
            struct.pack_into("<i", out, i, disp)
            struct.pack_into("<i", shifted, i, disp+8)
        expected = read(node, va, len(buf), ".text")
        mismatches = sum(x != y for x, y in zip(shifted, expected, strict=True))
        require(out == expected and mismatches == ref["control_mismatches"] >= len(ref["fields"]), "placed")
        total += len(buf)
        results[key] = [len(buf), len(ref["fields"]), mismatches, digest(bytes(out))]
    require(len(results) == 11 and total == 4408, "memchr subset")
    print("placed memchr", total, "fields", sum(x[1] for x in results.values()),
          "shifted differences", sum(x[2] for x in results.values()))
    return results


def dispatch(node, frames, records):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    cases = {}
    for start, sse, avx in ((0x4756010, 0x47560f0, 0x4756080),
                            (0x47562d0, 0x4756370, 0x4756330),
                            (0x4756570, 0x47569d0, 0x47565d0)):
        raw = read(node, start, frames[start]["end"]-start, ".text")
        ins = list(md.disasm(raw, start))
        sign, clear = [i for i in ins if i.mnemonic in ("js", "jns")]
        require(sign.mnemonic == "js" and clear.mnemonic == "jns", "opposite branches")
        for jump, taken, other in ((sign, avx, sse), (clear, sse, avx)):
            test = ins[ins.index(jump)-1]
            require(test.mnemonic == "test" and test.op_str == "ax, ax", "bit 15")
            for site, dest in ((int(jump.op_str, 16), taken), (jump.address+jump.size, other)):
                off = site-start
                require(raw[off:off+3] == b"\x48\x8d\x05" and resolve(raw, start, off+3) == dest, "backend")
        require(ins[-1].mnemonic == "jmp" and ins[-1].op_str == "rax" and
                any(i.mnemonic == "mov" and i.op_str in ("qword ptr [rcx], rax", "qword ptr [r8], rax")
                    for i in ins), "store and tail call")
        require("find_sse2" in records[hex(sse)]["role"] and "find_avx2" in records[hex(avx)]["role"], "roles")
        cases[hex(start)] = [hex(sse), hex(avx), sign.bytes.hex(), clear.bytes.hex()]
    return cases


def stable(report):
    # The object's own FDE length padding and CIE distance move with crate-hash
    # spelling. tree.unwind has already matched the CFI program to the node.
    out = json.loads(json.dumps(report, sort_keys=True))
    for rec in out["records"].values():
        if "unwind" in rec:
            rec["unwind"][0] = rec["unwind"][0][16:].rstrip("0")
    return out


def check(build):
    report = V["collect"](build)
    require(stable(report) == stable(json.loads((V["ITEMS"]/"RE-010-dex-hip3-json-link/report.json").read_text())),
            "reader")
    buf = Path("artifacts/node/115/hl-node").read_bytes()
    require(digest(buf) == report["sha256"], "node #115")
    frames = {f["start"]: f for f in eh_frame_records(buf)[1]}
    node = ELFFile(io.BytesIO(buf))
    elf, syms, defs = V["image"](build)
    local, rel = map(J["relative"], (elf, node))
    records, pcs, locations = {}, {}, {}
    totals = [0]*4
    native = {0x6355830: "_rjem_malloc", 0x635de30: "_rjem_sdallocx", 0x635a7a0: "_rjem_realloc",
              0x635a790: "_rjem_rallocx", 0x63577f0: "_rjem_mallocx"}
    literals = {0x456d73: b"capacity overflow", 0x46eb80: b"attempt to subtract with overflow",
                0x46ea12: "".join(f"{n:02}" for n in range(100)).encode(),
                0x46e9bd: b"panic in a destructor during cleanup", 0x46eadd: b"attempt to add with overflow",
                0x4400ef: b" index out of bounds: the len is \xc0\x12 but the index is \xc0\x00"}
    queue = [(v, 0) for v in sorted(V["LEAVES"])]
    while queue:
        va, depth = queue.pop(0)
        rec = records[hex(va)] if depth else report["records"][hex(va)]
        y, = [y for y in syms if DROP["canonical"](y.name) == rec["role"]]
        (o, sec, _), = defs[y.name]
        pc = y["st_value"]
        b = read(elf, pc, y["st_size"], ".text")
        for (r, g), edge in zip(V["fields"](o, sec), rec["fields" if depth else "edges"], strict=True):
            i, k = r["offset"], r["kind"]
            a, d = int(edge[2], 16), resolve(b, pc, i)
            name = r["symbol"].removeprefix(".text.unlikely.").removeprefix(".text.")
            require(edge[:2] == [i, k] and digest(sec.data()) == rec["source"], "prior")
            if a in V["CELLS"]:
                cell, target, tag = V["CELLS"][a]
                require(k == 9 and target == va and tag in name and rel[a] == cell
                        and rel[cell] == va and local[local[d]] == pc, "detector cell")
                continue
            if a == 0x64dfa60:
                require(k == 9 and rel[a] == 0x6500098 and "5CACHE" in name, "CPU cache")
                z, = [x for x in elf.get_section_by_name(".symtab").iter_symbols() if x.name == name]
                require(z["st_value"] == local[d], "cache pointer")
                continue
            if a == 0x63f0a50:
                for f, p in ((node, a), (elf, d)):
                    ins = read(f, p, 6, ".plt")
                    require(k == 4 and ins[:2] == b"\xff\x25" and
                            J["imports"](f)[resolve(ins, p, 2), 7] == name == "_Unwind_Resume", "PLT")
                continue
            if k == 2 and a in literals:
                data = literals[a]
                require(read(node, a, len(data), ".rodata") == data == read(elf, d, len(data), ".rodata"), "panic literal")
                continue
            if k == 2 and a in rel:
                rows = []
                for e, p, ptr in ((node, a, rel), (elf, d, local)):
                    size, line, col = struct.unpack("<QII", read(e, p+8, 16, ".data.rel.ro"))
                    path = read(e, ptr[p], size, ".rodata")
                    suffix = path[path.rindex(b"/src/"):].decode()
                    rows.append([suffix, line, col])
                require(rows[0][0] == rows[1][0] and locations.setdefault(hex(a), rows) == rows, "location suffix")
                continue
            if k == 9:
                a, d = rel[a], local[d]
            dest, = [s for s in syms if s["st_value"] == d and s.name == name]
            if a in native:
                require(name == native[a], "allocator")
                continue
            if a in pcs:
                require(pcs[a] == d, "single placement")
                continue
            pcs[a] = d
            if depth < 2 or a in (0x4755ac0, 0x4755d40):
                queue.append((a, depth+1))
            (obj, text, sym), = defs[name]
            n = frames[a]["end"]-a
            raw = text.data()
            require(len(raw) == n == dest["st_size"] == sym["st_size"] and not sym["st_value"], "extent")
            t, linked = read(node, a, n, ".text"), read(elf, d, n, ".text")
            rows = [r for r,_ in V["fields"](obj, text)]
            cmp = bp.compare(raw,t,rows)
            require(cmp["relocation_qualified"] and bp.compare(raw,linked,rows)["relocation_qualified"], "body")
            require(not bp.compare(raw,V["flip"](t,0),rows)["relocation_qualified"], "opcode")
            record = records[hex(a)] = dict(frame=frames[a], raw=cmp["raw_equal_bytes"],
                source=digest(raw),target=digest(t),role=DROP["canonical"](name),
                unwind=unwind(node,frames[a],name,obj,text),fields=[])
            for j,row in enumerate(rows):
                off = row["offset"]
                require(row["addend"] == -4 and raw[off:off+4] == bytes(4), "placement")
                require(not bp.compare(raw,t,rows[:j]+rows[j+1:])["relocation_qualified"], "omission")
                record["fields"].append([off, row["kind"], hex(resolve(t,a,off)),t[off:off+4].hex()])
            print(hex(a),cmp["raw_equal_bytes"],n,len(rows),bool(frames[a]["lsda"]))
            totals = [x+y for x,y in zip(totals, [cmp["raw_equal_bytes"],n,n-4*len(rows),len(rows)])]
    require(records.keys().isdisjoint(report["records"]) and len(pcs) == len(set(pcs.values())) == 31, "overlap")
    placed = place(node, syms, defs, {**records, **report["records"]})
    cases = dispatch(node, frames, records)
    print("total", len(records), totals)
    return dict(target=digest(buf), records=records, locations=locations, totals=totals, placed=placed, cases=cases)


if __name__ == "__main__":
    root = Path(sys.argv[1])
    (root/"dispatch.json").write_text(json.dumps(check(root), sort_keys=True, indent=2)+"\n")
