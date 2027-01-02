"""RE-001 #3929. Static comparison of two Arc release paths and their callees. MIT."""
from collections import Counter
import csv
import json
from pathlib import Path
import struct
import sys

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
            if not (sym["st_value"] == 0 and sym["st_size"] == sec.data_size):
                raise AssertionError()
            if not (sec.name == ".text." + sym.name):
                raise AssertionError()
            if not (sym.name not in items):
                raise AssertionError()
            items[sym.name] = (obj, sec)
    return items


def location(img, obj, q, d):
    s = obj.get_section(q["st_shndx"])
    if not (s.data() == read(img, d, 24)):
        raise AssertionError()
    rel, = obj.get_section_by_name(".rela" + s.name).iter_relocations()
    if not ((rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (0, 1, 0)):
        raise AssertionError()
    file = obj.get_section_by_name(".symtab").get_symbol(rel["r_info_sym"])
    path = obj.get_section(file["st_shndx"]).data()
    n, line, col = struct.unpack_from("<QII", s.data(), 8)
    if not (path[:n] == read(img, img.relative[d], n)):
        raise AssertionError()
    if not (path[:n].endswith(b"alloc/src/collections/btree/navigate.rs")):
        raise AssertionError()
    if not ((line, col) == {P:(600,48), Q:(198,39)}[d]):
        raise AssertionError()
    return [d, s.data().hex(), img.relative[d], path[:n].decode(), line, col]


def compare(img, ends, frames, obj, sec, a, names, locations):
    b = sec.data()
    t = read(img, a, ends[a]-a)
    if not (len(b) == len(t)):
        raise AssertionError()
    row = raw(obj, sec)
    if not (names.setdefault(a, row["symbol"]) == row["symbol"]):
        raise AssertionError()
    mask = set()
    for (off, kind, add, q), field, d in zip(fields(obj, sec), row["fields"], CALLS[a], strict=True):
        if not (add == -4 and b[off:off+4] == bytes(4)):
            raise AssertionError()
        if d in (P,Q):
            if not (kind == 2 and b[off-3:off] == bytes.fromhex("488d3d")):
                raise AssertionError()
            locations.append(location(img, obj, q, d))
        else:
            name = field[3]
            if not (TOKENS[d] in name and names.setdefault(d, name) == name):
                raise AssertionError()
            if d in SLOTS:
                if a == ITER and off in (229,499):
                    if not (d == FREE and kind == 9 and b[off-3:off].hex() == "488b1d"):
                        raise AssertionError()
                else:
                    if not (kind == 9 and b[off-2:off] in (b"\xff\x15", b"\xff\x25")):
                        raise AssertionError()
            else:
                if not (kind == 4 and b[off-1] in (232,233)):
                    raise AssertionError()
                if not (img.within(d, ".plt") if d == RESUME else d in ends):
                    raise AssertionError()
        mask.update(range(off, off+4))
    if not (len(mask) == 4*len(CALLS[a])):
        raise AssertionError()

    def fixed(x):
        return len(x) == len(b) and all(v == x[i] or i in mask for i,v in enumerate(b))

    def vector(x, p):
        return [dest(x,p,o) for o,*rest in row["fields"]]

    def same(x):
        return fixed(x) and vector(x,a) == CALLS[a]

    if not (same(t) and not same(t[:-1]) and not same(t+b"\0")):
        raise AssertionError()
    for i,v in enumerate(t):
        if not (not same(t[:i]+bytes([v^1])+t[i+1:])):
            raise AssertionError()
    candidates = [p for p,e in ends.items() if e-p == len(b)]
    hits = [[p, *vector(x,p)] for p in candidates if fixed(x := read(img,p,len(b)))]
    bound = [p for p,*vector_at_p in hits if vector_at_p == CALLS[a]]
    if not (bound == [a]):
        raise AssertionError()
    u = unwind(img, obj, sec, frames[a])
    if not (u["same_fixed"] == (a != TREE)):
        raise AssertionError()
    if a == TREE:
        src, tgt = (bytes.fromhex(u[k]) for k in ("source_hex","target_hex"))
        if not (src[21:] == tgt[21:] + bytes(4)):
            raise AssertionError()
    row.update(start=a, end=ends[a], target=t.hex(), raw=sum(v==w for v,w in zip(b,t)),
               fixed=len(t)-len(mask), links=CALLS[a], unwind=u, candidates=len(candidates),
               fixed_hits=hits, full=bound)
    print(hex(a), len(b), "raw", row["raw"], "fixed", row["fixed"], "fields", len(CALLS[a]),
          "hits", len(hits), "bound", len(bound), "LSDA", len(u["lsda_hex"])//2)
    return row


def callers(img, ends):
    path = ROOT / "RE-001-node115-consensus-read-drop/review.tsv"
    if not (sha(path.read_bytes()) == "746a977d33a77427606be7f7ad321098847c24ab3ea1e42991d7df7828152b97"):
        raise AssertionError()
    with path.open() as f:
        members = {int(r["start"],16):r["component"] for r in csv.DictReader(f, delimiter="\t")}
    if not (not members.keys() & CALLS.keys()):
        raise AssertionError()
    if not (sha(inv.CACHE.read_bytes()) == CACHE_SHA):
        raise AssertionError()
    sites = {SA:[], SB:[]}
    with inv.CACHE.open() as f:
        if not (json.loads(next(f)) == [SHA, "5.0.7"]):
            raise AssertionError()
        for line,(a,e) in zip(f, ends.items(), strict=True):
            p,q,_,refs = json.loads(line)
            if not ((a,e) == (p,q)):
                raise AssertionError()
            for off,k,d in refs:
                if d in sites:
                    pc = a+off
                    b = read(img, pc, 6)
                    if not (k == "branch_slot" and b[:2] in (b"\xff\x15", b"\xff\x25")):
                        raise AssertionError()
                    if not (dest(b, pc, 2) == d):
                        raise AssertionError()
                    sites[d].append([a,e,pc,b.hex(),members.get(a)])
    for slot,n,m in ((SA,20,8),(SB,29,18)):
        sources = {r[0]:r[-1] for r in sites[slot]}
        if not (len(sites[slot]) == n and len(sources) == m):
            raise AssertionError()
        if not (Counter(sources.values()) == Counter({"node-runtime":8, None:m-8})):
            raise AssertionError()
        if not ([k for k,v in img.relative.items() if v == SLOTS[slot]] == [slot]):
            raise AssertionError()
        print(hex(slot), n, "branches", m, "caller intervals", 8, "reviewed caller intervals")
    twins = {}
    for a in (0x2a96c30,0x2c84be0,0x5a4c110):
        b = read(img,a,ends[a]-a)
        if not (len(b) == 193):
            raise AssertionError()
        if not (b[7:19].hex() == "488b07f048ff0875094889df"):
            raise AssertionError()
        if not (b[45:59].hex() == "488b4310f048ff08750a488d7b10"):
            raise AssertionError()
        v = [dest(b,a,o) for o in (21,41,61,152)]
        if a == 0x5a4c110:
            if not (v == [0x64e7220,0x64e7278,0x64e7208,0x64e7208]):
                raise AssertionError()
        else:
            if not (v == [SA,0x64e7208,SB,SB]):
                raise AssertionError()
        twins[a] = dict(text=b.hex(),slots=v)
    return dict(sites=sites, twins=twins)


def measure(root):
    img = Image(TARGET.read_bytes())
    if not (sha(img.data) == SHA):
        raise AssertionError()
    print("node 115", SHA)
    ends = dict(load_fdes(img.data))
    if not (all(img.relative[d] == p and p in ends for d,p in SLOTS.items())):
        raise AssertionError()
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
        if not (before != after):
            raise AssertionError()
        if len(before) == len(after):
            mask = {i for off,*_ in windows[hex(a)]["fields"] for i in range(off,off+4)}
            delta = [i for i in range(len(before)) if before[i] != after[i] and i not in mask]
            if not (delta):
                raise AssertionError()
            if a == A:
                if not (delta == [54,124]):
                    raise AssertionError()
            if a == B:
                if not (delta == [60,121]):
                    raise AssertionError()
            rec["fixed_differences"] = delta
        negative[hex(a)] = rec
    if not (all(names[a] in items for a in (ENTRY,VALUE,TAIL))):
        raise AssertionError()
    if not (len(set(names.values())) == len(names)):
        raise AssertionError()
    # The same local code occurs as two consistent but separate helper chains.
    twin = {TREE:0x247b3b0, ITER:0x244cd00, GUARD:0x2431ed0, VALUE:0x2437be0,
            QUEUE:0x2501670, WRAP:0x24ae430, ENTRY:0x24b4d50, P:0x642fba8, Q:0x642fc20}
    for a,ds in CALLS.items():
        hits = windows[hex(a)]["fixed_hits"]
        if a in twin:
            if not (hits == [[twin[a], *[twin.get(d,d) for d in ds]], [a,*ds]]):
                raise AssertionError()
        else:
            if not (hits == [[a,*ds]]):
                raise AssertionError()
    for d in (P,Q):
        if not (img.relative[d] == img.relative[twin[d]] == 0x43a956):
            raise AssertionError()
        if not (read(img,d,24) == read(img,twin[d],24)):
            raise AssertionError()
    print("negative lengths", [len(r["source"])//2 for r in negative.values()])
    return dict(target=SHA, windows=windows, negative=negative, locations=locations, twins=twin,
                slots=SLOTS, callers=callers(img,ends))


if __name__ == "__main__":
    if not (__debug__):
        raise AssertionError()
    output = json.dumps(measure(Path(sys.argv[1])), sort_keys=True, indent=2) + "\n"
    path = HERE/"records.json"
    if sys.argv[2:] == ["--write"]:
        path.write_text(output)
    else:
        if not (path.read_text() == output):
            raise AssertionError()
