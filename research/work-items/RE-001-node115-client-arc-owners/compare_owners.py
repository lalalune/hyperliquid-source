"""RE-001 #3929. Static comparison of two Arc release paths and their callees. MIT."""
from collections import Counter
import csv
import json
from pathlib import Path
import struct
import sys


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


ROOT = Path("research/work-items")
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "RE-001-node115-consensus-timeout-chain"))
from compare_chain import (Image, SHA, TARGET, load, load_fdes, eh_frame_records,
                           raw, fields, read, sha, dest, unwind, inv, CACHE_SHA)
from flow import FREE, CLEAN, RESUME

A, B = 0x5a8c320, 0x5a8b840
SA, SB = 0x64e7238, 0x64e7240
TREE, QUEUE, ITER, GUARD, WRAP = 0x524c6b0, 0x585fa30, 0x51e4520, 0x51bb160, 0x57dba60
VALUE, ENTRY = 0x51c3c40, 0x57e35b0
P, Q, U = 0x64a36e8, 0x64a37a8, 0x64df830
PEER, AUX, TAIL = 0x64e5f80, 0x64e1088, 0x5a39fb0
SLOTS = {SA:A, SB:B, FREE:0x635de30, CLEAN:0x1680cab, PEER:0x5a8baa0,
         AUX:0x15516f0, U:0x1680c10}
CALLS = {
    A:[TREE, QUEUE, FREE, FREE, FREE, FREE, RESUME],
    B:[PEER, AUX, TAIL, FREE, TAIL, FREE, RESUME, CLEAN],
    TREE:[ITER, VALUE, ITER, GUARD, RESUME, CLEAN],
    GUARD:[ITER, VALUE, ITER],
    ITER:[FREE, FREE, FREE, FREE, P, U, Q, U],
    QUEUE:[ENTRY, ENTRY, ENTRY, CLEAN, ENTRY, WRAP, RESUME, CLEAN, CLEAN],
    WRAP:[ENTRY, ENTRY, RESUME, CLEAN],
}
TOKENS = {A:"9drop_slow", B:"9drop_slow", ITER:"10dying_next",
          TREE:"BTreeMap$LT$K", GUARD:"DropGuard", QUEUE:"VecDeque$LT$T", WRAP:"Dropper",
          ENTRY:"new..Entry$u20$as", VALUE:"new..Value$u20$as", TAIL:"new..Tail$u20$as",
          PEER:"release_peer", AUX:"release_aux", FREE:"_rjem_sdallocx",
          U:"unwrap_failed", CLEAN:"panic_in_cleanup", RESUME:"_Unwind_Resume"}


def objects(root):
    items = {}
    for path in sorted(root.glob("new.new.*-cgu.*.rcgu.o")):
        obj = load(path)
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or sym["st_shndx"] == "SHN_UNDEF":
                continue
            if not any(v in sym.name for v in TOKENS.values()):
                continue
            sec = obj.get_section(sym["st_shndx"])
            assert sym["st_value"] == 0 and sym["st_size"] == sec.data_size
            assert sec.name == ".text." + sym.name
            assert sym.name not in items
            items[sym.name] = (obj, sec)
    return items


def location(img, obj, q, d):
    s = obj.get_section(q["st_shndx"])
    assert s.data() == read(img, d, 24)
    rel, = obj.get_section_by_name(".rela" + s.name).iter_relocations()
    assert (rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (0, 1, 0)
    file = obj.get_section_by_name(".symtab").get_symbol(rel["r_info_sym"])
    path = obj.get_section(file["st_shndx"]).data()
    n, line, col = struct.unpack_from("<QII", s.data(), 8)
    assert path[:n] == read(img, img.relative[d], n)
    assert path[:n].endswith(b"alloc/src/collections/btree/navigate.rs")
    assert (line, col) == {P:(600,48), Q:(198,39)}[d]
    return [d, s.data().hex(), img.relative[d], path[:n].decode(), line, col]


def compare(img, ends, frames, obj, sec, a, names, locations):
    b = sec.data()
    t = read(img, a, ends[a]-a)
    assert len(b) == len(t)
    row = raw(obj, sec)
    assert names.setdefault(a, row["symbol"]) == row["symbol"]
    mask = set()
    for (off, kind, add, q), field, d in zip(fields(obj, sec), row["fields"], CALLS[a], strict=True):
        assert add == -4 and b[off:off+4] == bytes(4)
        if d in (P,Q):
            assert kind == 2 and b[off-3:off] == bytes.fromhex("488d3d")
            locations.append(location(img, obj, q, d))
        else:
            name = field[3]
            assert TOKENS[d] in name and names.setdefault(d, name) == name
            if d in SLOTS:
                if a == ITER and off in (229,499):
                    assert d == FREE and kind == 9 and b[off-3:off].hex() == "488b1d"
                else:
                    assert kind == 9 and b[off-2:off] in (b"\xff\x15", b"\xff\x25")
            else:
                assert kind == 4 and b[off-1] in (232,233)
                assert (img.within(d, ".plt") if d == RESUME else d in ends)
        mask.update(range(off, off+4))
    assert len(mask) == 4*len(CALLS[a])

    def fixed(x):
        return len(x) == len(b) and all(v == x[i] or i in mask for i,v in enumerate(b))

    def vector(x, p):
        return [dest(x,p,o) for o,*rest in row["fields"]]

    def same(x):
        return fixed(x) and vector(x,a) == CALLS[a]

    assert same(t) and not same(t[:-1]) and not same(t+b"\0")
    for i,v in enumerate(t):
        assert not same(t[:i]+bytes([v^1])+t[i+1:])
    candidates = [p for p,e in ends.items() if e-p == len(b)]
    hits = [[p, *vector(x,p)] for p in candidates if fixed(x := read(img,p,len(b)))]
    bound = [p for p,*vector_at_p in hits if vector_at_p == CALLS[a]]
    assert bound == [a]
    u = unwind(img, obj, sec, frames[a])
    assert u["same_fixed"] == (a != TREE)
    if a == TREE:
        src, tgt = (bytes.fromhex(u[k]) for k in ("source_hex","target_hex"))
        assert src[21:] == tgt[21:] + bytes(4)
    row.update(start=a, end=ends[a], target=t.hex(), raw=sum(v==w for v,w in zip(b,t)),
               fixed=len(t)-len(mask), links=CALLS[a], unwind=u, candidates=len(candidates),
               fixed_hits=hits, full=bound)
    print(hex(a), len(b), "raw", row["raw"], "fixed", row["fixed"], "fields", len(CALLS[a]),
          "hits", len(hits), "bound", len(bound), "LSDA", len(u["lsda_hex"])//2)
    return row


def callers(img, ends):
    path = ROOT / "RE-001-node115-consensus-read-drop/review.tsv"
    assert sha(path.read_bytes()) == "746a977d33a77427606be7f7ad321098847c24ab3ea1e42991d7df7828152b97"
    with path.open() as f:
        members = {int(r["start"],16):r["component"] for r in csv.DictReader(f, delimiter="\t")}
    assert not members.keys() & CALLS.keys()
    assert sha(inv.CACHE.read_bytes()) == CACHE_SHA
    sites = {SA:[], SB:[]}
    with inv.CACHE.open() as f:
        assert json.loads(next(f)) == [SHA, "5.0.7"]
        for line,(a,e) in zip(f, ends.items(), strict=True):
            p,q,_,refs = json.loads(line)
            assert (a,e) == (p,q)
            for off,k,d in refs:
                if d in sites:
                    pc = a+off
                    b = read(img, pc, 6)
                    assert k == "branch_slot" and b[:2] in (b"\xff\x15", b"\xff\x25")
                    assert dest(b, pc, 2) == d
                    sites[d].append([a,e,pc,b.hex(),members.get(a)])
    for slot,n,m in ((SA,20,8),(SB,29,18)):
        sources = {r[0]:r[-1] for r in sites[slot]}
        assert len(sites[slot]) == n and len(sources) == m
        assert Counter(sources.values()) == Counter({"node-runtime":8, None:m-8})
        assert [k for k,v in img.relative.items() if v == SLOTS[slot]] == [slot]
        print(hex(slot), n, "branches", m, "caller intervals", 8, "reviewed caller intervals")
    twins = {}
    for a in (0x2a96c30,0x2c84be0,0x5a4c110):
        b = read(img,a,ends[a]-a)
        assert len(b) == 193
        assert b[7:19].hex() == "488b07f048ff0875094889df"
        assert b[45:59].hex() == "488b4310f048ff08750a488d7b10"
        v = [dest(b,a,o) for o in (21,41,61,152)]
        if a == 0x5a4c110:
            assert v == [0x64e7220,0x64e7278,0x64e7208,0x64e7208]
        else:
            assert v == [SA,0x64e7208,SB,SB]
        twins[a] = dict(text=b.hex(),slots=v)
    return dict(sites=sites, twins=twins)


def measure(root):
    img = Image(TARGET.read_bytes())
    assert sha(img.data) == SHA
    print("node 115", SHA)
    ends = dict(load_fdes(img.data))
    assert _strict_all(img.relative[d] == p and p in ends for d,p in SLOTS.items())
    frames = {r["start"]:dict(r,end=ends[r["start"]]) for r in eh_frame_records(img.data)[1]
              if r["start"] in CALLS}
    items = objects(root/"actual")
    wrong = objects(root/"wrong")
    windows, names, locations, negative = {}, {}, [], {}
    for a in CALLS:
        if a in (A,B):
            name, = [n for n,(obj,sec) in items.items()
                     if TOKENS[a] in n and sec.data_size == ends[a]-a]
        else:
            name = names[a]
        obj, sec = items[name]
        windows[hex(a)] = compare(img, ends, frames, obj, sec, a, names, locations)
        (alt, s), = [v for n,v in wrong.items() if n.split(".llvm.")[0] == name.split(".llvm.")[0]]
        rec = raw(alt,s)
        before = sec.data()
        after = s.data()
        assert before != after
        if len(before) == len(after):
            mask = {i for off,*_ in windows[hex(a)]["fields"] for i in range(off,off+4)}
            delta = [i for i in range(len(before)) if before[i] != after[i] and i not in mask]
            assert delta
            if a == A:
                assert delta == [54,124]
            if a == B:
                assert delta == [60,121]
            rec["fixed_differences"] = delta
        negative[hex(a)] = rec
    assert all(names[a] in items for a in (ENTRY,VALUE,TAIL))
    assert len(set(names.values())) == len(names)
    # The same local code occurs as two consistent but separate helper chains.
    twin = {TREE:0x247b3b0, ITER:0x244cd00, GUARD:0x2431ed0, VALUE:0x2437be0,
            QUEUE:0x2501670, WRAP:0x24ae430, ENTRY:0x24b4d50, P:0x642fba8, Q:0x642fc20}
    for a,ds in CALLS.items():
        hits = windows[hex(a)]["fixed_hits"]
        if a in twin:
            assert hits == [[twin[a], *[twin.get(d,d) for d in ds]], [a,*ds]]
        else:
            assert hits == [[a,*ds]]
    for d in (P,Q):
        assert img.relative[d] == img.relative[twin[d]] == 0x43a956
        assert read(img,d,24) == read(img,twin[d],24)
    print("negative lengths", [len(r["source"])//2 for r in negative.values()])
    return dict(target=SHA, windows=windows, negative=negative, locations=locations, twins=twin,
                slots=SLOTS, callers=callers(img,ends))


if __name__ == "__main__":
    assert __debug__
    output = json.dumps(measure(Path(sys.argv[1])), sort_keys=True, indent=2) + "\n"
    path = HERE/"records.json"
    if sys.argv[2:] == ["--write"]:
        path.write_text(output)
    else:
        assert path.read_text() == output
