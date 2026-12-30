"""RE-001 #3929. Compare the history, removal and difference collectors."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-001-agent-edges-3900d60"))
from edges import SLOTS, compare, digest, m, require, trees

WINDOW_PREFIX = "node115-history-removal-sets-"
SHARD = "research/byte-windows/dep-rust-alloc-02.json"
CASES = {
    0x22bad90: ("key",510,{0x2af6580:[0x2af67ea,0x2af694d,0x2af6dd9]},
                34,367,"consensus","borrowed execution-history address set"),
    0x22bc320: ("row",478,{0x23ebea0:[0x23edc34,0x23ee437],0x23f0a80:[0x23f2cd2,0x23f34c7]},
                16,478,"exchange","maker removal IDs from 32-byte rows"),
    0x22bfdb0: ("difference",1167,{0x2e157c0:[0x2e16701]},
                46,395,"consensus","copied address set difference"),
}


def location(image, address):
    name = image.relative[address]
    length = int.from_bytes(image.read(address+8,8),"little")
    path = "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/iter/traits/exact_size.rs"
    require(length == len(path) and image.read(name,length) == path.encode(), "location path")
    return tuple(int.from_bytes(image.read(address+off,4),"little") for off in (16,20))


def memcpy_slot(image, va):
    table = image.elf.get_section_by_name(".rela.dyn")
    rel, = [r for r in table.iter_relocations() if r["r_offset"] == va]
    sym = image.elf.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"])
    require(rel["r_info_type"] == 6 and rel["r_addend"] == 0 and
            sym.name == "memcpy" and sym["st_shndx"] == "SHN_UNDEF", "memcpy")


def children(node, image, funcs, spans, rels, fields):
    results = []
    for pos in {12:(3,5,7,9),7:(2,3),19:(1,7,9,14,16)}[len(fields)]:
        field = fields[pos]
        x, y = field.get("target_fn",field["target"]), field.get("linked_fn",field["linked"])
        size, length = funcs[y]["st_size"], spans[x]-x
        raw, probe = node.read(x,length), image.read(y,size)
        result = dict(start=x, linked=y, symbol=funcs[y].name, target_size=length,
                      source_size=size, target_hash=digest(raw), source_hash=digest(probe))
        if size == length:
            masks = [dict(offset=r["r_offset"]-y, width=4, type=r["r_info_type"], addend=r["r_addend"])
                     for r in rels if y <= r["r_offset"] < y+size]
            require(all(r["type"] in (2,4,9) for r in masks), "helper relocations")
            comp = compare(probe,raw,masks)
            require(comp["relocation_qualified"], "helper probe")
            result.update(comparison=comp, fields=masks, source=probe.hex())
        results.append(result)
    return results


def run(node, spans, folder, x):
    stem, size, callers, lsda, negative, _, _ = CASES[x]
    control = m.Image(folder/"control")
    old, = [s for s in control.elf.get_section_by_name(".symtab").iter_symbols()
            if "BTreeSet" in s.name and "9from_iter17" in s.name]
    require(old["st_size"] == negative, "control length")
    control_hash = digest(control.read(old["st_value"],old["st_size"]))
    image = m.Image(folder / "probe")
    symtab = image.elf.get_section_by_name(".symtab")
    funcs = {s["st_value"]:s for s in symtab.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"}
    y, = [addr for addr,s in funcs.items() if "BTreeSet" in s.name and "9from_iter17" in s.name]
    require(funcs[y]["st_size"] == size, "whole from_iter")
    personality, = [v for v,s in funcs.items() if s.name == "rust_eh_personality"]
    sf, right = trees.unwind(image, y, size, lsda, personality)
    b = image.read(y, size)
    all_rels = list(image.elf.get_section_by_name(".rela.text").iter_relocations())
    rels = sorted((r for r in all_rels
                   if y <= r["r_offset"] < y+size), key=lambda r:r["r_offset"])
    require(len(rels) == {"key":12,"row":7,"difference":19}[stem], "field count")
    for caller,site in callers.items():
        code = node.read(caller,spans[caller]-caller)
        require([caller+i-1 for i,u,op in m.references(code,caller)
                 if u == x and op == "call"] == site, "caller")
    tf, left = trees.unwind(node, x, size, lsda, 0x5cad7b0)
    require(left[0] == right[0] and left[2] == right[2] and
            left[1].rstrip(b"\0") == right[1].rstrip(b"\0"), "frame")
    a = node.read(x, size)
    direct = {0x2506ac0:"4fold17",0x1cdcdb0:"9bulk_push17",
              0x26c8910:"insertion_sort_shift_left",0x243c310:"27bulk_build_from_sorted_iter17"}
    got = {**SLOTS, 0x64e4df8:(0x4f3cef0,"driftsort_main"),
           0x64e4df0:(0x4f3b740,"driftsort_main"),0x64df590:(0x63577f0,"_rjem_mallocx")}
    expected = ([0x64df498,0x64df480,0x64df498,0x2506ac0,0x64df480,0x1cdcdb0,
                0x64df4a0,0x26c8910,0x64df490,0x64e4df8,0x64df4a0,m.PLT]
                if stem == "key" else
                [0x64df480,0x64df590,0x243c310,0x64e4df0,0x64df498,0x64df4a0,m.PLT])
    if stem == "difference":
        direct.update({0x22b3b10:"4next17",0x231e050:"do_reserve_and_handle"})
        got[0x64e1e60] = (0x167bb81,"assert_failed")
        expected = [0x64df508,0x22b3b10,0x64df498,0x64df480,0x64df498,0x64df508,
                    0x22b3b10,0x231e050,0x64df480,0x1cdcdb0,0x642cce8,0x64e1e60,
                    0x642cce8,0x64e1e60,0x26c8910,0x64df490,0x64e4df8,0x64df4a0,m.PLT]
    fields = []
    for (i,u,op),(j,v,verb),r,dst in zip(m.references(a,x), m.references(b,y), rels,
                                         expected, strict=True):
        require(i == j == r["r_offset"]-y and op == verb == ("lea" if u == 0x642cce8 else "call") and u == dst, "call")
        s = symtab.get_symbol(r["r_info_sym"])
        kind, add = r["r_info_type"], r["r_addend"]
        f = dict(offset=i, width=4, target=u, linked=v, type=kind, symbol=s.name,
                 base=s["st_value"], addend=add)
        if u in direct:
            require(kind == 4 and s["st_value"]+add+4 == v and direct[u] in funcs[v].name,
                    "direct callee")
            f.update(function=funcs[v].name, linked_size=funcs[v]["st_size"])
            if u == 0x22b3b10:
                require("btree..set..Difference" in funcs[v].name, "set difference")
        elif u == 0x642cce8:
            require(kind == 2 and s["st_value"]+add+4 == v and
                    location(image,v) == location(node,u) == (122,9), "exact_size.rs")
            f.update(line=122,column=9)
        elif u == 0x64df508:
            require(kind == 9 and add == -4 and s.name == "memcpy", "copy")
            memcpy_slot(node,u)
            memcpy_slot(image,v)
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
    if stem == "row":
        start = old["st_value"]
        control_fields = [dict(offset=r["r_offset"]-start,width=4,type=r["r_info_type"],addend=r["r_addend"])
                          for r in control.elf.get_section_by_name(".rela.text").iter_relocations()
                          if start <= r["r_offset"] < start+size]
        miss = compare(control.read(start,size),a,control_fields)
        require(not miss["relocation_qualified"] and len(control_fields) == 7,"second word")
    else:
        miss = None
    for k in range(len(fields)):
        require(not compare(b,a,fields[:k]+fields[k+1:])["relocation_qualified"], "omitted field")
    record = dict(start=x, end=x+size, linked=y, callers=callers, symbol=funcs[y].name,
                  source_body_sha256=digest(b), target_hash=digest(a),
                  target_frame=tf, source_frame=sf, relocations=fields, comparison=q,
                  rejected=trees.controls(a,b,x,y,fields))
    return b, dict(target_sha256=trees.SHA, text_sha256=digest(image.elf.get_section_by_name(".text").data()),
                   negative=miss, control_hash=control_hash, control_length=old["st_size"], records=[record],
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
            id=WINDOW_PREFIX+f"{a:x}", target="node115", component=CASES[a][-2], dependency="rust-alloc",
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
        folder = Path((args.build/stem).read_text(encoding="utf-8").strip())
        body, link = run(node,spans,folder/"first",x)
        require((body,link) == run(node,spans,folder/"second",x), "repeat")
        r, = link.pop("records")
        doc["links"][stem] = link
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
