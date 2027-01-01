"""RE-001 #3929. Compare three dependency FDEs against two borrowed key collectors."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-001-agent-edges-3900d60"))
from edges import SLOTS, compare, digest, m, require, trees

WINDOW_PREFIX = "node115-borrowed-address-set-"
SHARD = "research/byte-windows/dep-rust-alloc-02.json"
# target: stride, next, bulk_push, driftsort slot, driftsort implementation, caller -> sites
CASES = {
    0x22bb880: (96, 0x238a120, 0x1cf4750, 0x64e4e08, 0x36e2eb0,
                {0x28a9db0:[0x28a9f8b], 0x28aa370:[0x28aa8e1], 0x28ab0a0:[0x28ab611],
                 0x28ac490:[0x28aca53], 0x28aced0:[0x28ad493]}),
    0x22bdb00: (20, 0x2387b20, 0x1cf4750, 0x64e4e08, 0x36e2eb0,
                {0x26994a0:[0x2699736], 0x2922b10:[0x2922ee8, 0x2923128]}),
    0x22bdfa0: (96, 0x238a120, 0x1cdcdb0, 0x64e4df8, 0x4f3cef0,
                {0x28aa050:[0x28aa136, 0x28aa2a3], 0x28ad910:[0x28addfe]}),
}
SIZE = 1177
# Previously rebuilt destinations. Check their placed bytes independently.
PLACED = {
    0x238a120: ("sysroot-imports-link", 270894),
    0x2387b20: ("wave20-mono-link", 5969),
    0x231e050: ("sort-reverse-link", 2354),
    0x1cf4750: ("btree-bulk-link", 9247),
    0x1cdcdb0: ("sysroot-peer-relocations", 43961),
    0x26c8910: ("core-sort-link", 21134),
    0x36e2eb0: ("hashbrown-collections-drift-link", 5037),
    0x4f3cef0: ("hashbrown-collections-drift-link", 95875),
}


def placed(node, addr, size):
    packet, off = PLACED[addr]
    name = "placed.bin" if packet == "sysroot-peer-relocations" else "linked-code.bin"
    path = HERE.parent / ("RE-002-node115-" + packet) / name
    raw = node.read(addr, size)
    compiled = path.read_bytes()[off:off+size]
    refs = []
    if addr in (0x238a120,0x1cdcdb0):
        doc, index = (("linked-comparison",199) if addr == 0x238a120 else ("comparison",120))
        record = json.loads(path.with_name(doc+".json").read_text())["records"][index]
        require(record["start"] == addr and record["target_body_sha256"] == digest(raw)
                and record["source_body_sha256"] == digest(compiled), "helper hashes")
        refs = record["relocations"]
    q = compare(compiled,raw,refs)
    require(q["relocation_qualified"], f"helper {addr:x}")
    return dict(path=str(path.relative_to(ROOT)), offset=off, size=size, sha256=digest(raw),
                raw=q["raw_equal_bytes"], fields=refs)


def run(node, spans, folder, stride):
    image = m.Image(folder / "probe")
    symtab = image.elf.get_section_by_name(".symtab")
    funcs = {s["st_value"]:s for s in symtab.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"}
    y, = [addr for addr,s in funcs.items() if "BTreeSet" in s.name and "9from_iter17" in s.name]
    require(funcs[y]["st_size"] == SIZE, "whole from_iter")
    personality, = [v for v,s in funcs.items() if s.name == "rust_eh_personality"]
    sf, right = trees.unwind(image, y, SIZE, 35, personality)
    b = image.read(y, SIZE)
    rels = sorted((r for r in image.elf.get_section_by_name(".rela.text").iter_relocations()
                   if y <= r["r_offset"] < y+SIZE), key=lambda r:r["r_offset"])
    require(len(rels) == 13, "field count")
    rows = []
    for x, (width, step, bulk, slot, sort, callers) in CASES.items():
        if width != stride:
            continue
        for caller, sites in callers.items():
            code = node.read(caller, spans[caller]-caller)
            require([caller+i-1 for i,u,op in m.references(code,caller)
                     if u == x and op == "call"] == sites, "caller")
        tf, left = trees.unwind(node, x, SIZE, 35, 0x5cad7b0)
        require(left[0] == right[0] and left[2] == right[2] and
                left[1].rstrip(b"\0") == right[1].rstrip(b"\0"), "frame")
        a = node.read(x, SIZE)
        direct = {step:"4step17", bulk:"9bulk_push17", 0x231e050:"do_reserve_and_handle",
                  0x26c8910:"insertion_sort_shift_left"}
        got = {**SLOTS, slot:(sort,"driftsort_main")}
        expected = [step,0x64df498,0x64df480,0x64df498,step,0x231e050,0x64df480,
                    bulk,0x26c8910,0x64df490,slot,0x64df4a0,m.PLT]
        fields = []
        for (i,u,op),(j,v,verb),r,dst in zip(m.references(a,x), m.references(b,y), rels,
                                             expected, strict=True):
            require(i == j == r["r_offset"]-y and op == verb == "call" and u == dst, "call")
            s = symtab.get_symbol(r["r_info_sym"])
            kind, add = r["r_info_type"], r["r_addend"]
            f = dict(offset=i, width=4, target=u, linked=v, type=kind, symbol=s.name,
                     base=s["st_value"], addend=add)
            if u in direct:
                require(kind == 4 and s["st_value"]+add+4 == v and direct[u] in funcs[v].name,
                        "direct callee")
                f.update(function=funcs[v].name, linked_size=funcs[v]["st_size"])
                if u == step:
                    end = m.dest(image.read(v,5),v,1)
                    require(image.read(v,1) == b"\xe9" and funcs[v]["st_size"] == 5 and
                            "btree..map..Iter" in funcs[end].name and "4next17" in funcs[end].name,
                            "iterator trampoline")
                    f.update(iterator=end, iterator_symbol=funcs[end].name,
                             iterator_size=funcs[end]["st_size"])
            elif u == m.PLT:
                require(kind == 4 and add == -4 and s.name == "_Unwind_Resume", "resume")
                m.primary.resume(node,u)
                m.primary.resume(image,v)
            else:
                addr, tag = got[u]
                require(kind == 9 and add == -4 and tag in s.name and node.relative[u] == addr
                        and image.relative[v] == s["st_value"], "slot")
                f.update(target_fn=addr, linked_fn=image.relative[v], linked_size=s["st_size"])
            if (dest := f.get("target_fn",u)) in PLACED:
                f["placement"] = placed(node,dest,spans[dest]-dest)
            fields.append(f)
        q = compare(b,a,fields)
        require(q["relocation_qualified"], "non-field mismatch")
        for k in range(len(fields)):
            require(not compare(b,a,fields[:k]+fields[k+1:])["relocation_qualified"], "omitted field")
        rows.append(dict(start=x, end=x+SIZE, stride=stride, linked=y, callers=callers,
                         symbol=funcs[y].name, source_body_sha256=digest(b), target_hash=digest(a),
                         target_frame=tf, source_frame=sf, relocations=fields, comparison=q,
                         rejected=trees.controls(a,b,x,y,fields)))
    return b, rows, digest(image.elf.get_section_by_name(".text").data())


def build_delta(records, bodies_sha, census_sha):
    prefix = str(HERE.relative_to(ROOT))
    binary, doc = prefix+"/bodies.bin", prefix+"/census.json"
    windows = []
    require([r["start"] for r in records] == sorted(CASES), "selection")
    for j,r in enumerate(records):
        a = r["start"]
        require(r["end"] == a+SIZE and r["comparison"]["relocation_qualified"], "coverage")
        require(r["source_offset"] >= 0, "negative source offset")
        windows.append(dict(
            id=WINDOW_PREFIX+f"{a:x}", target="node115", component="foundation", dependency="rust-alloc",
            label=f"BTreeSet::from_iter, 20-byte keys borrowed from {r['stride']}-byte rows ({a:#x})",
            start=a, end=a+SIZE, target_body_sha256=r["target_hash"], evidence=doc,
            source_kind="Rust 1.95.0 ThinLTO, layout representatives",
            boundary_basis="Complete caller-referenced FDE, STT_FUNC, CFI, LSDA and .rela.text",
            source=dict(path=binary, encoding="binary", offset=r["source_offset"], length=SIZE,
                        body_sha256=r["source_body_sha256"]),
            relocations=dict(path=doc, pointer=["records",j,"relocations"])))
    return dict(windows=windows, evidence_sha256={binary:bodies_sha,doc:census_sha})


def register_shard():
    sys.path.insert(0,str(ROOT/"tools"))
    from register_census_delta import register
    index = ROOT/"research/byte-windows.json"
    old = json.loads(index.read_text())
    require(SHARD in old["shards"], "owner shard")
    register(HERE)
    registry = json.loads(index.read_text())
    rows = registry["windows"][len(old["windows"]):]
    require([w["start"] for w in rows] == sorted(CASES), "registered addresses")
    registry["windows"] = old["windows"]
    shard = ROOT/SHARD
    doc = json.loads(shard.read_text())
    doc["windows"].extend(rows)
    shard.write_text(json.dumps(doc,separators=(",",":"))+"\n")
    index.write_text(json.dumps(registry,separators=(",",":"),ensure_ascii=False)+"\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build",type=Path)
    parser.add_argument("--write",action="store_true")
    parser.add_argument("--register",action="store_true")
    args = parser.parse_args()
    node = m.Image(ROOT/"artifacts/node/115/hl-node")
    require(digest(node.data) == trees.SHA, "node 115")
    spans = {r["start"]:r["end"] for r in node.fdes}
    ledger = HERE.parent/"RE-001-node115-fde-residual-ledger-s3/residual.tsv"
    empty = {int(a,16):int(b,16) for a,b,*_,owner in
             (s.split("\t") for s in ledger.read_text().splitlines()[1:]) if not owner}
    require(all(empty[a] == spans[a] == a+SIZE for a in CASES), "S3")
    data, records, links = b"", [], {}
    print("node115",trees.SHA)
    for kind,stride in [("narrow",20),("wide",96)]:
        folder = Path((args.build/kind/"root").read_text().strip())
        b, rows, h = run(node,spans,folder/"first",stride)
        require((b,rows,h) == run(node,spans,folder/"second",stride), "relink")
        control = m.Image(folder/"first/control")
        fn, = [s for s in control.elf.get_section_by_name(".symtab").iter_symbols()
               if "BTreeSet" in s.name and "9from_iter17" in s.name]
        require(fn["st_size"] == 1171, "control length")
        links[kind] = dict(text_sha256=h, control_length=1171,
                           control_hash=digest(control.read(fn["st_value"],1171)))
        print(kind,"two links",h,"control",fn["st_size"])
        for r in rows:
            r["source_offset"] = len(data)
            records.append(r)
        data += b
    records.sort(key=lambda r:r["start"])
    for r in records:
        x = r["start"]
        pos = SIZE-r["source_offset"]
        negative = compare(data[pos:pos+SIZE],node.read(x,SIZE),r["relocations"])
        require(not negative["relocation_qualified"], "wrong stride")
        r["other_stride"] = negative
        q = r["comparison"]
        print(hex(x),q["raw_equal_bytes"],"raw",q["equal_non_relocation_bytes"],"outside",
              len(r["relocations"]),"fields",r["rejected"],"mutations rejected",
              negative["equal_non_relocation_bytes"],"outside with wrong stride")
        for f in r["relocations"]:
            print(hex(f["offset"]),f["type"],hex(f["target"]),hex(f["linked"]))
    doc = dict(target_sha256=trees.SHA,links=links,records=records)
    for name,blob in [("bodies.bin",data),("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes() == blob, "replay")
    if args.register:
        register_shard()


if __name__ == "__main__":
    main()
