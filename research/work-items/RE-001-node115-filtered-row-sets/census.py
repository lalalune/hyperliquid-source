"""RE-001 #3929. Compare two filtered row projections into BTreeSet."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-001-agent-edges-3900d60"))
from edges import SLOTS, compare, digest, m, require, trees

WINDOW_PREFIX = "node115-filtered-row-sets-"
SHARD = "research/byte-windows/dep-rust-alloc-02.json"
CASES = {
    0x22baf90: ("probe", 861, {0x2ae6d70:0x2ae735b, 0x2cb2570:0x2cb2b5b},
                0x2391b20, 0x1d394c0, 0x26cb640, 0x64e4e00, 0x4f3f270,
                "four-byte values from 24-byte rows"),
    0x22bce50: ("signers", 785, {0x2e112f0:0x2e1173e},
                0x294d600, 0x1cdcdb0, 0x26c8910, 0x64e4df8, 0x4f3cef0,
                "20-byte keys filtered from 248-byte rows"),
}


def children(node, image, funcs, spans, rels, fields):
    results = []
    for pos in (0, 3, 5, 6, 9):
        field = fields[pos]
        x, y = field.get("target_fn",field["target"]), field.get("linked_fn",field["linked"])
        if pos == 0 and "iterator" in field:
            y = field["iterator"]
        size, length = funcs[y]["st_size"], spans[x]-x
        raw, probe = node.read(x,length), image.read(y,size)
        result = dict(start=x, linked=y, symbol=funcs[y].name, target_size=length,
                      source_size=size, target_hash=digest(raw), source_hash=digest(probe))
        if size == length:
            masks = [dict(offset=r["r_offset"]-y, width=4, type=r["r_info_type"], addend=r["r_addend"])
                     for r in rels if y <= r["r_offset"] < y+size]
            require(len(masks) == (25 if pos == 5 else int(x == 0x26c8910)), "helper relocation count")
            comp = compare(probe,raw,masks)
            require(comp["relocation_qualified"], "helper probe")
            result.update(comparison=comp, fields=masks, source=probe.hex())
        results.append(result)
    return results


def run(node, spans, folder, x):
    stem, size, callers, step, bulk, small, slot, sort, _ = CASES[x]
    control = m.Image(folder/"control")
    old, = [s for s in control.elf.get_section_by_name(".symtab").iter_symbols()
            if "BTreeSet" in s.name and "9from_iter17" in s.name]
    require(old["st_size"] != size, "copied control")
    control_hash = digest(control.read(old["st_value"],old["st_size"]))
    image = m.Image(folder / "probe")
    symtab = image.elf.get_section_by_name(".symtab")
    funcs = {s["st_value"]:s for s in symtab.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"}
    y, = [addr for addr,s in funcs.items() if "BTreeSet" in s.name and "9from_iter17" in s.name]
    require(funcs[y]["st_size"] == size, "whole from_iter")
    personality, = [v for v,s in funcs.items() if s.name == "rust_eh_personality"]
    sf, right = trees.unwind(image, y, size, 39, personality)
    b = image.read(y, size)
    all_rels = list(image.elf.get_section_by_name(".rela.text").iter_relocations())
    rels = sorted((r for r in all_rels
                   if y <= r["r_offset"] < y+size), key=lambda r:r["r_offset"])
    require(len(rels) == 12, "field count")
    for caller,site in callers.items():
        code = node.read(caller,spans[caller]-caller)
        require([caller+i-1 for i,u,op in m.references(code,caller)
                 if u == x and op == "call"] == [site], "caller")
        require(site-caller == (0x5eb if stem == "probe" else 0x44e), "caller offset")
    if stem == "signers":
        require(spans[step] == step+291, "selector extent")
        selector = node.read(step,291)
        calls = [(step+i-1,u) for i,u,op in m.references(selector,step) if op == "call"]
        require(calls == [(0x294d636,0x57f54e0),(0x294d693,0x238e850),(0x294d6db,0x4d37ea0)],
                "ring and tree membership search")
        require(node.read(0x294d673,7).hex() == "488d85f8000000", "selector stride")
    else:
        require(node.read(0x22bb00d,4).hex() == "488d4818" and
                node.read(0x22bb016,4).hex() == "488d5014", "ring and field offsets")
        require(node.read(0x26cb679,5).hex() == "410fc80fce", "big endian comparisons")
    tf, left = trees.unwind(node, x, size, 39, 0x5cad7b0)
    require(left[0] == right[0] and left[2] == right[2] and
            left[1].rstrip(b"\0") == right[1].rstrip(b"\0"), "frame")
    a = node.read(x, size)
    direct = {step:("4step17" if stem == "probe" else "8try_fold17"), bulk:"9bulk_push17", 0x231e050:"do_reserve_and_handle",
              small:"insertion_sort_shift_left"}
    got = {**SLOTS, slot:(sort,"driftsort_main")}
    expected = [step,0x64df480,step,0x231e050,0x64df480,
                bulk,small,0x64df490,0x64df498,slot,0x64df4a0,m.PLT]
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
            if u == step and stem == "probe":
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
        fields.append(f)
    q = compare(b,a,fields)
    require(q["relocation_qualified"], "non-field mismatch")
    for k in range(len(fields)):
        require(not compare(b,a,fields[:k]+fields[k+1:])["relocation_qualified"], "omitted field")
    record = dict(start=x, end=x+size, linked=y, callers=callers, symbol=funcs[y].name,
                  source_body_sha256=digest(b), target_hash=digest(a),
                  target_frame=tf, source_frame=sf, relocations=fields, comparison=q,
                  rejected=trees.controls(a,b,x,y,fields))
    return b, dict(target_sha256=trees.SHA, text_sha256=digest(image.elf.get_section_by_name(".text").data()),
                   control_hash=control_hash, control_length=old["st_size"], records=[record],
                   helpers=children(node,image,funcs,spans,all_rels,fields))


def build_delta(records, bodies_sha, census_sha):
    prefix = str(HERE.relative_to(ROOT))
    binary, doc = prefix+"/bodies.bin", prefix+"/census.json"
    windows = []
    require([r["start"] for r in records] == list(CASES), "selection")
    for j,r in enumerate(records):
        a = r["start"]
        size = CASES[a][1]
        require(r["end"] == a+size and r["comparison"]["relocation_qualified"], "coverage")
        windows.append(dict(
            id=WINDOW_PREFIX+f"{a:x}", target="node115", component="foundation", dependency="rust-alloc",
            label=f"BTreeSet::from_iter, {CASES[a][-1]} ({a:#x})",
            start=a, end=a+size, target_body_sha256=r["target_hash"], evidence=doc,
            source_kind="Rust 1.95.0 ThinLTO, layout representatives",
            boundary_basis="Complete caller-referenced FDE, STT_FUNC, CFI, LSDA and .rela.text",
            source=dict(path=binary, encoding="binary", offset=r["source_offset"], length=size,
                        body_sha256=r["source_body_sha256"]),
            relocations=dict(path=doc, pointer=["records",j,"relocations"])))
    return dict(windows=windows, evidence_sha256={binary:bodies_sha,doc:census_sha})


def register_shard():
    sys.path.insert(0,str(ROOT/"tools"))
    from register_census_delta import register
    index = ROOT/"research/byte-windows.json"
    old = json.loads(index.read_text(encoding="utf-8"))
    require(SHARD in old["shards"], "owner shard")
    register(HERE)
    registry = json.loads(index.read_text(encoding="utf-8"))
    rows = registry["windows"][len(old["windows"]):]
    require([w["start"] for w in rows] == list(CASES), "registered addresses")
    registry["windows"] = old["windows"]
    shard = ROOT/SHARD
    doc = json.loads(shard.read_text(encoding="utf-8"))
    doc["windows"].extend(rows)
    shard.write_text(json.dumps(doc,separators=(",",":"))+"\n", encoding="utf-8")
    index.write_text(json.dumps(registry,separators=(",",":"),ensure_ascii=False)+"\n", encoding="utf-8")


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
             (s.split("\t") for s in ledger.read_text(encoding="utf-8").splitlines()[1:]) if not owner}
    data = b""
    doc = dict(target_sha256=trees.SHA,records=[],links={})
    for x,(stem,size,*_) in CASES.items():
        require(empty[x] == spans[x] == x+size, "S3")
        folder = Path((args.build/stem/"root").read_text(encoding="utf-8").strip())
        body, link = run(node,spans,folder/"first",x)
        require((body,link) == run(node,spans,folder/"second",x), "repeat")
        doc["links"][stem] = link
        r, = link.pop("records")
        r["source_offset"] = len(data)
        doc["records"].append(r)
        data += body
        print("node115",trees.SHA,"two links",link["text_sha256"],"control",link["control_length"])
        q = r["comparison"]
        print(hex(x),q["raw_equal_bytes"],"raw",q["equal_non_relocation_bytes"],"outside",
              len(r["relocations"]),"fields",r["rejected"],"mutations rejected")
        for f in r["relocations"]:
            print(hex(f["offset"]),f["type"],hex(f["target"]),hex(f["linked"]))
        for h in link["helpers"]:
            print(hex(h["start"]),h["target_size"],h["source_size"],h.get("comparison",{}).get("raw_equal_bytes","open"))
    for name,blob in [("bodies.bin",data),("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes() == blob, "replay")
    if args.register:
        register_shard()


if __name__ == "__main__":
    main()
