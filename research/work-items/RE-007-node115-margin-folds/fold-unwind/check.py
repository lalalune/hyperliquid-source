"""Compare linked Rust margin unwind records to #115, statically. MIT."""
import json
import struct
import subprocess
import sys
from pathlib import Path

parent = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(parent / "totals-placement"))
from replay import decode, v, require, cs


class Image:
    def __init__(self, path):
        self.img = path.read_bytes()
        self.sections = {s["name"]: s for s in v.sections(self.img)}
        self.frames = {r["start"]: r for r in v.eh_frame_records(self.img)[1]}
        self.dynamic = {p: a for p, k, a in v.relocations(
            v.section(self.img, self.sections[".rela.dyn"])) if k == 8}

    def read(self, key, va, size):
        s = self.sections[key]
        pos = va - s["address"]
        require(0 <= pos <= s["size"] - size, "bounds")
        off = s["offset"] + pos
        return self.img[off:off+size]

    def entry(self, va):
        n = int.from_bytes(self.read(".eh_frame", va, 4), "little")
        return self.read(".eh_frame", va, n+4)

    def personality(self, va):
        rec = self.entry(va)
        require(rec[9:19] == bytes.fromhex("7a504c5200017810079b"), "zPLR")
        slot = va + 19 + struct.unpack_from("<i", rec, 19)[0]
        addr = self.dynamic[slot]
        return slot, addr, self.frames[addr]["end"] - addr

    def table(self, va):
        head = self.read(".gcc_except_table", va, 4)
        require(head[:3] == b"\xff\xff\x01" and head[3] < 128, "cleanup LSDA")
        return self.read(".gcc_except_table", va, head[3]+4)


def compare(raw, target, fields):
    require(len(raw) == len(target), "extent")
    out = bytearray(raw)
    for off, old, new in fields:
        require(struct.unpack_from("<i", raw, off)[0] == old, "source displacement")
        struct.pack_into("<i", out, off, new)
    require(out == target, "record mismatch")
    require(all(v.flip(out, i) != target for i in range(len(out))), "flip")
    return dict(source=raw.hex(), target=target.hex(), placed=out.hex(), fields=fields,
                before=sum(x == y for x,y in zip(raw,target)), after=len(out), flips=len(out))


def paths(img, start, end, table):
    body = decode(img.read(".text", start, end-start), start)
    calls = {a: i for a,i in body.items() if i.mnemonic == "call"}
    matches = {}
    data = iter(table[4:])
    def leb(first):
        val = first & 127
        shift = 7
        while first & 128:
            first = next(data)
            val |= (first & 127) << shift
            shift += 7
        return val
    rows = []
    for first in data:
        off, size, pad, action = leb(first), leb(next(data)), leb(next(data)), leb(next(data))
        lo, hi = start + off, start + off + size
        require(lo in body and (hi in body or hi == end) and not action, "range")
        require(not pad or start+pad in body, "landing")
        entries = []
        for a,i in calls.items():
            if lo <= a+i.size-1 < hi:
                require(a not in matches, "overlap")
                matches[a] = start+pad if pad else None
                entries.append([hex(a), i.bytes.hex()])
        rows.append(dict(range=[hex(lo),hex(hi)], landing=hex(start+pad) if pad else None,
                         calls=entries))
    require(matches == {0x3beb3ea:0x3beb6d4, 0x3beb454:0x3beb6d4,
        0x3beb48f:0x3beb6d4, 0x3beb615:0x3beb6d6, 0x3beb64c:0x3beb6d6,
        0x3beb673:0x3beb6d6, 0x3beb6cc:0x3beb6d4, 0x3beb6f2:None, 0x3beb6fb:None},
        "landing map")
    require(set(matches) == set(calls), "unaccounted call")
    return rows


def run(a,b):
    target = Image(v.ROOT / v.NODE)
    require(v.digest(target.img) == v.SHA, "artifact")
    require(a.resolve() != b.resolve(), "two builds")
    for p, sha in json.loads((parent/"records.json").read_text(encoding="utf-8"))["sources"].items():
        require(v.digest((v.ROOT/p).read_bytes()) == sha, p)
    records = {}
    for build in (a,b):
        path = build / "release/folds"
        src = Image(path)
        symbols = subprocess.check_output(["nm","-S",path], text=True).splitlines()
        for name,start,end,_,_ in v.WINDOWS:
            sym, = [s.split() for s in symbols if f"{len(name)}{name}17h" in s]
            loc = int(sym[0],16)
            sf, tf = src.frames[loc], target.frames[start]
            require(int(sym[1],16) == sf["end"]-loc == end-start and tf["end"] == end, "range")
            def field(key, off):
                return (off, *(f[key]-f["fde"]-off for f in (sf,tf)))
            fields = [(4, *(f["fde"]+4-f["cie"] for f in (sf,tf))), field("start",8)]
            row = dict(source=sf, target=tf)
            if name == "deficits":
                fields.append(field("lsda",17))
                sp,tp = src.personality(sf["cie"]),target.personality(tf["cie"])
                require(sp[2] == tp[2] == 1439 and tp[:2] == (0x64efa28,0x5cad7b0), "personality")
                require(any(s.endswith(" rust_eh_personality") and int(s.split()[0],16)==sp[1]
                            for s in symbols), "Rust personality")
                row["personality"] = [sp,tp]
                records["zPLR"] = compare(src.entry(sf["cie"]),target.entry(tf["cie"]),
                    [(19,sp[0]-sf["cie"]-19,tp[0]-tf["cie"]-19)])
                table = target.table(tf["lsda"])
                row["lsda"] = compare(src.table(sf["lsda"]), table, [])
                row["paths"] = paths(target,start,end,table)
                row["cleanup"] = target.read(".text",0x3beb6d4,end-0x3beb6d4).hex()
                # Redirect first range from the trampoline to the valid second pad.
                require(table[7:9] == bytes.fromhex("c406"), "first pad")
                try:
                    paths(target,start,end,table[:7]+bytes.fromhex("c606")+table[9:])
                except ValueError as error:
                    require(str(error) == "landing map", "unrelated control error")
                    row["rejected_redirect"] = "0x3beb6d4 -> 0x3beb6d6"
                else:
                    raise ValueError("redirect accepted")
            else:
                require(not sf["lsda"] and not tf["lsda"], "unexpected LSDA")
                cie = compare(src.entry(sf["cie"]),target.entry(tf["cie"]),[])
                require(records.setdefault("zR",cie) == cie, "shared CIE")
            row["fde"] = compare(src.entry(sf["fde"]),target.entry(tf["fde"]),fields)
            require(records.setdefault(name,row) == row, "build drift")
        if build == a:
            first = json.dumps(records,sort_keys=True)
        else:
            require(first == json.dumps(records,sort_keys=True), "CIE drift")
    parts = [records[k]["fde"] for k in ("deficits","available","totals")]
    parts.extend([records["zR"],records["zPLR"],records["deficits"]["lsda"]])
    print(json.dumps(dict(node=v.SHA, capstone=cs.__version__, records=records,
          totals={k:sum(p[k] for p in parts) for k in ("before","after","flips")}),indent=2))


if __name__ == "__main__":
    run(*map(Path,sys.argv[1:]))
