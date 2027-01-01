"""RE-001 #3914. Compare the stored/query vote order in the deque search."""
from pathlib import Path
import argparse
import json
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "research/work-items/RE-001-agent-edges-3900d60"))
from edges import compare, digest, m, require, trees
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

WINDOW_PREFIX = "node115-i3914-vote-deque-"
TEXT = "d026ee86b81d15d05905f1be8a0ae7e2d0801644b00938c503f669ee9483a7be"
PAIRS = [(0x57d5580, 0x57fa7e0, 0x935244, 0x5375fa0),
         (0x24a8b30, 0x24c7fa0, 0x5ee50c, 0x28abef0)]


def frame(e, va, size):
    f = e.index[va]
    require(f["end"] == va+size and f["lsda"] is None, "extent or LSDA")
    def raw(k):
        head = e.read(f[k], 4)
        require(len(head) == 4, "frame header")
        width, = struct.unpack("<I", head)
        blob = e.read(f[k], 4+width)
        require(len(blob) == 4+width, "frame extent")
        return blob
    return dict(f, cie_hex=raw("cie").hex(), fde_hex=raw("fde").hex())


def branch_table(n, l, u, v, x, y):
    dec = Cs(CS_ARCH_X86, CS_MODE_64)
    code = n.read(x, 3696)
    starts = {ins.address-x for ins in dec.disasm(code, x)}
    require(code[0x32:0x38] == bytes.fromhex("31c04883f970"), "rank limit")
    def offsets(e, pos, base):
        return [pos+d-base for d in struct.unpack("<113i", e.read(pos, 452))]
    arms = offsets(n, u, x)
    require(arms == offsets(l, v, y) and set(arms) <= starts, "switch projection")
    rels = [r for r in l.elf.get_section_by_name(".rela.rodata").iter_relocations()
            if v <= r["r_offset"] < v+452]
    for i, (r, arm) in enumerate(zip(rels, arms, strict=True)):
        sym = l.tab.get_symbol(r["r_info_sym"])
        require(r["r_info_type"] == 2 and r["r_offset"] == v+i*4 and
                sym["st_info"]["type"] == "STT_SECTION" and
                l.elf.get_section(sym["st_shndx"]).name == ".text" and
                sym["st_value"]+r["r_addend"]-i*4 == y+arm, "table relocation")
    def valid(buf):
        return len(buf)==452 and [v+d-y for d in struct.unpack("<113i",buf)] == arms
    source = l.read(v,452)
    require(valid(source) and not valid(source[:-1]) and not valid(source+bytes(1)), "switch extent")
    for i in range(113):
        bad = bytearray(source)
        bad[4*i] ^= 1
        require(not valid(bad), "corrupt arm")
    return dict(target=u, linked=v, arms=arms, target_hex=n.read(u,452).hex(),
                linked_hex=l.read(v,452).hex(), addends=[r["r_addend"] for r in rels])


def run(n, path):
    l = m.Image(path)
    require(digest(l.elf.get_section_by_name(".text").data()) == TEXT, "linked text")
    l.index = {f["start"]:f for f in l.fdes}
    l.tab = l.elf.get_section_by_name(".symtab")
    funcs = [s for s in l.tab.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"]
    fn, = [s for s in funcs if "6locate28_" in s.name]
    search, = [s for s in funcs if "16binary_search_by17" in s.name]
    rels = list(l.elf.get_section_by_name(".rela.text").iter_relocations())
    def inventory(y, size):
        return sorted((r for r in rels if y <= r["r_offset"] < y+size), key=lambda r:r["r_offset"])

    def pair(x, symbol, size, table, closure):
        y = symbol["st_value"]
        require(symbol["st_size"] == size, "STT_FUNC size")
        a, b = n.read(x, size), l.read(y, size)
        tf, sf = frame(n,x,size), frame(l,y,size)
        require(tf["cie_hex"] == sf["cie_hex"] and tf["fde_hex"][24:] == sf["fde_hex"][24:],
                "frame program")
        fields, helpers, switch = [], {}, None
        for r in inventory(y, size):
            i, kind, add = r["r_offset"]-y, r["r_info_type"], r["r_addend"]
            sym = l.tab.get_symbol(r["r_info_sym"])
            u, v = m.dest(a,x,i), m.dest(b,y,i)
            require(a[i-2:i] == b[i-2:i], "instruction bytes")
            if kind == 9:
                require(table and a[i-2:i] == b"\xff\x15" and sym.name == "memcmp" and
                        add == -4 and u == 0x64dfb50, "import")
                for elf, slot in ((n,u),(l,v)):
                    trees.filt.imported(elf,slot,sym.name)
            else:
                require(sym["st_value"]+add+4 == v, "linker resolution")
                if kind == 2:
                    require(i == 65 and u == table and a[i-3:i] == b"\x48\x8d\x15" and
                            l.elf.get_section(sym["st_shndx"]).name == ".rodata", "table load")
                    switch = branch_table(n,l,u,v,x,y)
                else:
                    require(kind == 4 and a[i-1] in (0xe8,0xe9), "branch")
                    if closure:
                        require(u == closure and v == fn["st_value"] and sym.name == fn.name
                                and a[i-1] == 0xe8 and add == -4, "stored-key closure")
                    elif u not in helpers:
                        # Check each direct endpoint independently. Its own operands
                        # remain open and receive no coverage credit here.
                        fs = [s for s in funcs if s["st_value"] == v]
                        if sym["st_info"]["type"] == "STT_SECTION":
                            require(l.elf.get_section(sym["st_shndx"]).name == ".text", "local branch")
                        else:
                            require(add == -4 and sym.name in {s.name for s in fs}, "helper symbol")
                        length, = {s["st_size"] for s in fs}
                        require(n.index[u]["end"] == u+length and l.index[v]["end"] == v+length,
                                "callee extent")
                        left, right = n.read(u,length), l.read(v,length)
                        inner = [dict(offset=k["r_offset"]-v, width=4, type=k["r_info_type"], addend=k["r_addend"])
                                 for k in inventory(v,length)]
                        q = compare(right,left,inner)
                        require(q["relocation_qualified"], "callee non-field bytes")
                        helpers[u] = dict(linked=v, length=length, names=[s.name for s in fs],
                                          target_hash=digest(left), source_hash=digest(right),
                                          diagnostic=q, fields=inner)
                    else:
                        require(helpers[u]["linked"] == v, "callee split")
            fields.append(dict(offset=i, width=4, type=kind, addend=add, symbol=sym.name,
                               symbol_va=sym["st_value"], target=u, linked=v))
        if closure:
            require([f["offset"] for f in fields] == [67,202,238,347,384], "five search sites")
        else:
            require(switch and len(fields)==40 and len(helpers)==26 and
                    len({h["linked"] for h in helpers.values()})==25, "callee count")
            aliases = {k for k,h in helpers.items() if h["linked"]==0x2fe90}
            require(aliases == ({0x4e01bb0,0x4e02280} if x==PAIRS[0][0] else
                                {0x2e359d0,0x2e34ae0}), "folded map ordering")
        q = compare(b,a,fields)
        require(q["relocation_qualified"], "non-field difference")
        for k in range(len(fields)):
            require(not compare(b,a,fields[:k]+fields[k+1:])["relocation_qualified"], "omission")
        return dict(start=x,end=x+size,linked=y,target_hash=digest(a),source_offset=0,
                    source_body_sha256=digest(b),symbol=symbol.name,relocations=fields,
                    comparison=q,target_frame=tf,source_frame=sf,switch=switch,helpers=helpers,
                    rejected=trees.controls(a,b,x,y,fields))

    rows = []
    for x, q, table, caller in PAIRS:
        require(n.index[caller]["end"]==caller+1433, "round extent")
        for offset in (0x141,0x39e):
            body = n.read(caller,1433)
            require(body[offset-1]==0xe8 and m.dest(body,caller,offset)==q,"round to deque")
        comp = pair(x,fn,3696,table,None)
        comp["queue"] = pair(q,search,433,None,x)
        comp["queue"]["compiled_hex"] = l.read(search["st_value"],433).hex()
        rows.append(comp)
    require(rows[0]["switch"]["arms"]==rows[1]["switch"]["arms"], "twin switch")
    return dict(target_sha256=trees.SHA, text_sha256=TEXT, records=rows[:1], twin=rows[1]), l.read(fn["st_value"],3696)


def build_delta(records, bodies_sha, census_sha):
    r, = records
    require(r['comparison']['relocation_qualified'] and len(r['relocations']) == 40
            and r['start']==0x57d5580 and r['end']==0x57d63f0 and r['linked']==0x280a0 and
            r['source_body_sha256']==bodies_sha, 'unverified closure')
    base = HERE.relative_to(ROOT).as_posix()
    binary, evidence = base + '/bodies.bin', base + '/census.json'
    window = dict(
        id=WINDOW_PREFIX + '57d5580', component='l1-shared', target='node115',
        label='Global vote ordering in deque lookup (0x57d5580)',
        start=r['start'], end=r['end'], target_body_sha256=r['target_hash'],
        source=dict(path=binary, encoding='binary', offset=0, length=3696, body_sha256=bodies_sha),
        source_kind='Independent Rust 1.95.0 ThinLTO probe',
        boundary_basis='Complete #115 and linked .text FDEs, STT_FUNC and 40 checked .rela.text fields',
        evidence=evidence, relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={binary: bodies_sha, evidence: census_sha})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("build", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    n = m.Image(ROOT/"artifacts/node/115/hl-node")
    require(digest(n.data)==trees.SHA,"target")
    n.index = {f["start"]:f for f in n.fdes}
    doc, data = run(n,args.build/"first/search")
    require((doc,data)==run(n,args.build/"second/search"),"build repeat")
    for path, blob in [("bodies.bin",data),("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        if args.write:
            (HERE/path).write_bytes(blob)
        require((HERE/path).read_bytes()==blob,"replay")
    print("node115",trees.SHA,"two links",TEXT)
    for row in [*doc["records"],doc["twin"]]:
        for r in [row, row["queue"]]:
            c = r["comparison"]
            print(hex(r["start"]),hex(r["linked"]),c["raw_equal_bytes"],"raw of",c["bytes"],
                  c["non_relocation_bytes"],"outside",len(r["relocations"]),"fields",
                  r["rejected"],"mutations rejected")
            for f in r["relocations"]:
                print(hex(f["offset"]),f["type"],hex(f["target"]),hex(f["linked"]),f["symbol"] or "(section)")
        print("switch",hex(row["switch"]["target"]),len(row["switch"]["arms"]),"arms",
              len(row["helpers"]),"distinct helper pairs")


if __name__ == "__main__":
    main()
