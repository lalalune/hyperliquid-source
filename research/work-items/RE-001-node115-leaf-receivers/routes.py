"""Follow real Alloy block disposal through distinct signed transaction drops."""
from collections import Counter
from pathlib import Path
import json
import struct
import sys

from drops import BLOCKS, HERE, PATH, MSG, PLT, SLOTS, c, compare, timer

# Discriminant dispatch, panic bytes, panic Location and specialized children.
FAMILIES = {
    0x29ed650: (0x5e9d4c, 0x5eb26c, 0x642de88, 0x230fe00, 0x230fec0),
    0x4534290: (0x7bda20, 0x7be329, 0x647a7d0, 0x3d93690, 0x3d93750),
    0x5635980: (0x93d368, 0x93ed6f, 0x64bcbc0, 0x5b23ca0, 0x5b23d60),
}


def check(root, image, frames, previous, block, joined=False):
    outlined = block == 0x29ed650
    body, headers, tx = BLOCKS[block]
    table, message, location, blob, auth = FAMILIES[block]
    build = root / "joined" if joined else root / ("outlined" if outlined else "inline")
    lib = c.load(build/"libowned.so")
    imports = timer.imports(lib)
    rel = {r["r_offset"]: r["r_addend"] for r in lib.get_section_by_name(".rela.dyn").iter_relocations()
           if r["r_info_type"] == 8}
    symbols = {s.name: (s["st_value"], s["st_size"]) for s in lib.get_section_by_name(".symtab").iter_symbols()
               if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]}
    roles = {tx: "135drop", blob: "69drop", auth: "69drop", body: "176drop",
             block: "33drop", headers: "82drop"}
    edges = {tx: {73: 0x22fb2f0, 82: blob, 111: 0x22fb3f0, 120: auth} if outlined
             else {240: blob, 406: auth}}
    if outlined:
        roles.update({0x22fb2f0: "108drop", 0x22fb3f0: "108drop"})
    if outlined or joined:
        edges[block] = {44: body, 62: body}
        edges[body] = {49: tx, 353: tx, 393: headers}
    objects = [c.load(x) for x in sorted(build.glob("owned.owned.*.rcgu.o"))]
    selected = {}
    for a, prefix in roles.items():
        suffix = {blob: "TxEip4844", auth: "TxEip7702", 0x22fb2f0: "TxEip1559",
                  0x22fb3f0: "TxEip2930"}.get(a, "")
        (obj, sym), = [(o, s.name) for o in objects for s in o.get_section_by_name(".symtab").iter_symbols()
                       if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] and suffix in s.name
                       and prefix + "_in_place" in s.name]
        sec = obj.get_section_by_name(".text."+sym)
        pc, size = symbols[sym]
        if not (size == sec.data_size):
            raise AssertionError()
        selected[a] = (obj, sym, sec, pc)

    def get(a, n):
        return c.read(image, a, n)

    def read(a, n):
        return timer.fetch(lib, a, n)

    # A 270-byte caller in this build is evidence against simultaneous identity.
    negative = {}
    if not (outlined or joined):
        _, sym, sec, pc = selected[body]
        if not (sec.data_size == 270):
            raise AssertionError()
        target = bytes.fromhex(previous[hex(body)]["target"])
        if not (len(target) == 446):
            raise AssertionError()
        links = {o: c.dest(read(pc,270), pc, o) for o, k, ad, s in c.raw(selected[body][0],sec)["fields"]
                 if k == 4 and ad == -4 and s.removeprefix(".text.") == selected[tx][1]}
        if not (links == {49: selected[tx][3], 177: selected[tx][3]}):
            raise AssertionError()
        negative = dict(name=sym, pc=pc, source=sec.data().hex(), linked=read(pc,270).hex(), links=links,
                        target=hex(body), length=len(target))
        for a in (block, body, headers):
            del selected[a]

    cases = {}
    for a, (obj, sym, sec, pc) in selected.items():
        b = sec.data()
        n = len(b)
        if not (frames[a]["end"] == a+n):
            raise AssertionError()
        t, y = get(a,n), read(pc,n)
        if a in (block, body, headers):
            if not ((t.hex(), b.hex()) == (previous[hex(a)]["target"], previous[hex(a)]["source"])):
                raise AssertionError()
        masks = []
        local = {}
        switch = {}
        for o, k, ad, s in c.raw(obj,sec)["fields"]:
            if not (ad == -4 and b[o:o+4] == bytes(4)):
                raise AssertionError()
            d, x = c.dest(t,a,o), c.dest(y,pc,o)
            if o in edges.get(a, {}):
                if not (k == 4 and d == edges[a][o]):
                    raise AssertionError()
                if not (s.removeprefix(".text.") == selected[d][1] and x == selected[d][3]):
                    raise AssertionError()
                local[o] = d
            elif s == "_Unwind_Resume":
                if not (k == 4 and d == PLT):
                    raise AssertionError()
                timer.plt(lib,x,imports)
            elif k == 9:
                label, = [key for key in SLOTS if key in s]
                if not ((d,image.relative[d]) == SLOTS[label] and rel[x] == symbols[s][0]):
                    raise AssertionError()
            elif d == table:
                if not (k == 2 and a == tx):
                    raise AssertionError()
                raw = obj.get_section_by_name(s)
                if not (raw.data() == bytes(16)):
                    raise AssertionError()
                offsets = []
                for i, (at, kind, add, dest) in enumerate(c.raw(obj,raw)["fields"]):
                    if not ((at,kind,dest.removeprefix(".text.")) == (4*i,2,sym)):
                        raise AssertionError()
                    offsets.append(add-at)
                if not (len(set(offsets)) == 4 and all(0 <= j < n for j in offsets)):
                    raise AssertionError()
                for arr, origin, fetch in ((d,a,get),(x,pc,read)):
                    if not ([v+arr-origin for v in struct.unpack("<4i",fetch(arr,16))] == offsets):
                        raise AssertionError()
                switch = dict(offsets=offsets,target=get(d,16).hex(),linked=read(x,16).hex(),
                              fields=c.raw(obj,raw)["fields"])
            elif d == message:
                if not (k == 2 and read(x,len(MSG)) == get(d,len(MSG)) == MSG):
                    raise AssertionError()
            else:
                if not (k == 2 and d == location):
                    raise AssertionError()
                if not (read(x,24) == get(d,24) == struct.pack("<QQII",0,len(PATH),91,18)):
                    raise AssertionError()
                if not (read(rel[x],len(PATH)) == get(image.relative[d],len(PATH)) == PATH):
                    raise AssertionError()
            masks.append(dict(offset=o,kind=k,addend=ad,width=4,node=d,linked=x,symbol=s))
        if not (local == edges.get(a,{}) and bool(switch) == (a == tx)):
            raise AssertionError()
        result = compare(b,t,masks)
        if not (result["relocation_qualified"] and compare(b,y,masks)["relocation_qualified"]):
            raise AssertionError()
        fixed = set(range(n)) - {m["offset"]+j for m in masks for j in range(4)}

        def valid(z):
            return len(z) == n and all(z[j] == b[j] for j in fixed) and all(
                c.dest(z,a,m["offset"]) == m["node"] for m in masks)

        if not (valid(t) and not valid(t[:-1]) and not valid(t+b'\0')):
            raise AssertionError()
        if not (all(not valid(t[:i]+bytes([q^1])+t[i+1:]) for i,q in enumerate(t))):
            raise AssertionError()
        for o, dest in local.items():
            for wrong in (0x23001a0,0x3d85960,0x5b11010,0x22fb2f0,0x22fb3f0,0x452f820,0x562b310,0x4536010,0x563fcd0,
                          0x3d93690,0x3d93750,0x5b23ca0,0x5b23d60):
                if wrong != dest:
                    if not (not valid(t[:o]+struct.pack("<i",wrong-a-o-4)+t[o+4:])):
                        raise AssertionError()
        u = c.unwind(image,obj,sec,frames[a])
        if a == 0x29f26d0 or (joined and a == headers):
            src, dst = bytes.fromhex(u["source_hex"]), bytes.fromhex(u["target_hex"])
            if not (not u["same_fixed"] and src[:4] == struct.pack("<I",104) and dst[:4] == struct.pack("<I",100)):
                raise AssertionError()
            if not (src[12:17] == dst[12:17] and src[21:] == dst[21:] + bytes(4)):
                raise AssertionError()
        else:
            if not (u["same_fixed"]):
                raise AssertionError()
        stats = dict(size=n,raw=result["raw_equal_bytes"],linked_raw=sum(j==l for j,l in zip(t,y)),
                     fixed=len(fixed),fields=len(masks),lsda=len(u["lsda_hex"])//2,edges=len(local))
        print(hex(a),*stats.values())
        cases[hex(a)] = dict(name=sym,pc=pc,end=a+n,target=t.hex(),source=b.hex(),linked=y.hex(),
                             fields=masks,switch=switch,unwind=u,metrics=stats)
    result = dict(cases=cases, negative=negative)
    if joined:
        # The exported coercion identifies the actual drop reached through
        # the descriptor in this same build. Compare the shared prefix only.
        descriptor = {0x4534290: 0x648eb98, 0x5635980: 0x64ab750}[block]
        obj, sym, _, pc = selected[block]
        root_sec = obj.get_section_by_name(".text.block")
        entry, length = symbols["block"]
        code = read(entry, length)
        if not (length == root_sec.data_size == 11):
            raise AssertionError()
        if not (code[:6] == root_sec.data()[:6] == bytes.fromhex("4889f8488d15")):
            raise AssertionError()
        if not (code[10:] == root_sec.data()[10:] == b"\xc3"):
            raise AssertionError()
        (off, kind, add, table_name), = c.raw(obj, root_sec)["fields"]
        if not ((off, kind, add) == (6, 2, -4)):
            raise AssertionError()
        table_sec = obj.get_section_by_name(table_name)
        (at, kind, add, target), = c.raw(obj, table_sec)["fields"]
        if not ((at, kind, add, target.removeprefix(".text.")) == (0, 1, 0, sym)):
            raise AssertionError()
        table_pc = c.dest(code, entry, off)
        if not (rel[table_pc] == pc and image.relative[descriptor] == block):
            raise AssertionError()
        header = struct.pack("<QQQ", 0, 888, 8)
        if not (table_sec.data() == read(table_pc, 24) == get(descriptor, 24) == header):
            raise AssertionError()
        if not ([image.relative[descriptor+i] for i in (24, 32)] == [0x4305850, 0x4305840]):
            raise AssertionError()
        if not (all(image.relative[descriptor] != other for other in BLOCKS if other != block)):
            raise AssertionError()
        result["descriptor"] = dict(native=descriptor, table=table_pc, drop=pc,
                                    entry=entry, linked=code.hex(), source=root_sec.data().hex(),
                                    header=header.hex(), coercion=c.raw(obj, root_sec)["fields"],
                                    pointer=c.raw(obj, table_sec)["fields"])
    return result


if __name__ == "__main__":
    if not (__debug__):
        raise AssertionError()
    image = c.Image(c.TARGET.read_bytes())
    if not (c.sha(image.data) == c.SHA):
        raise AssertionError()
    print("node 115",c.SHA)
    prior = json.loads((HERE/"drops.json").read_bytes())
    if not (prior["target"] == c.SHA):
        raise AssertionError()
    node = c.load(c.TARGET)
    timer.plt(node,PLT,timer.imports(node))
    frames = {r["start"]:r for r in c.eh_frame_records(image.data)[1]}
    joined = "--joined" in sys.argv
    report = {hex(b):check(Path(sys.argv[1]), image, frames, prior["matched"], b, joined)
              for b in FAMILIES if not joined or b != 0x29ed650}
    rows = [r for group in report.values() for r in group["cases"].values()]
    if not (len({r["end"] for r in rows}) == len(rows) == (12 if joined else 14)):
        raise AssertionError()
    print(len(rows),dict(sum((Counter(r["metrics"]) for r in rows),Counter())))
    data = json.dumps(dict(target=c.SHA,groups=report),sort_keys=True,indent=2)+"\n"
    path = HERE/("joined.json" if joined else "routes.json")
    if "--write" in sys.argv:
        path.write_text(data)
    if not (path.read_text() == data):
        raise AssertionError()
