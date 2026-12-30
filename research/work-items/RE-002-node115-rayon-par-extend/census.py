"""Compare the three 12-byte rayon <Vec<T> as ParallelExtend<T>>::par_extend trampolines of node #115 with bodies
compiled by the RE-002-i3912-rayon-collect harness (build.sh there, unchanged).

Each #115 body tail-jumps to one collect_with_consumer instance that RE-002-i3912-rayon-collect matched. A compiled
par_extend is taken for a target only if its one relocation names a collect_with_consumer whose body is the one that
packet stored for that same #115 callee. The comparison is tools/byte_progress.compare.

census.py                          verify stored records against the authenticated capture
census.py --write BUILD [BUILD2]   extract from RE-002-i3912-rayon-collect/build.sh output (BUILD/u10)
"""
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("deps_wave_join", HERE.parent / "RE-002-node115-deps-wave-join/census.py")
join = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(join)
require, digest = join.require, join.digest
REL = HERE.relative_to(join.ROOT).as_posix()
COLLECT = HERE.parent / "RE-002-i3912-rayon-collect"
GROUP = "u10/release/deps/*.rcgu.o"
KIND = ("rustc 1.95.0 ThinLTO build (10 codegen units) of the RE-002-i3912-rayon-collect harness (rayon 1.10.0 "
        "par_iter().map(..).collect::<Vec<_>>() over stand-in element types), jemalloc")
PREFIX = ("_ZN5rayon4iter6extend91_$LT$impl$u20$rayon..iter..ParallelExtend$LT$T$GT$$u20$for$u20$alloc..vec..Vec$LT$T$GT$$GT$"
          "10par_extend17h")
CALLEE = "_ZN5rayon4iter7collect21collect_with_consumer17h"
LABEL = ("rayon 1.10.0 <Vec<T> as ParallelExtend<T>>::par_extend for an indexed map over a slice (len read at +8, "
         "tail call into collect_with_consumer 0x%x) [stand-in element types]; callers %s")
TARGETS = {0x3D9C4B0: (0x4301B30, (0x3C6D667,)), 0x3D9CE60: (0x4301E90, (0x2B1E3A9, 0x565C468, 0x565DC87, 0x59EDCC5, 0x5A6E976)),
           0x3D9D160: (0x4301CE0, (0x37135DA,))}


def elf_functions(data):
    """(name, body, [(offset, kind, addend, symbol)]) for each function section of a relocatable ELF64 object."""
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shnum, shstrndx = struct.unpack_from("<HH", data, 0x3C)
    heads = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + 64 * i) for i in range(shnum)]

    def text(sec, at):
        base = heads[sec][4]
        return data[base + at:data.index(bytes(1), base + at)].decode()
    names = [text(shstrndx, h[0]) for h in heads]
    symtab = next(i for i, h in enumerate(heads) if h[1] == 2)
    syms = [struct.unpack_from("<IBBHQQ", data, heads[symtab][4] + 24 * i) for i in range(heads[symtab][5] // 24)]

    def symname(i):
        s = syms[i]
        return text(heads[symtab][6], s[0]) if s[0] else names[s[3]]
    relas = dict((h[7], i) for i, h in enumerate(heads) if h[1] == 4)
    for i, h in enumerate(heads):
        if h[1] == 1 and h[2] & 4 and names[i].startswith(".text."):
            rels = []
            if i in relas:
                r = heads[relas[i]]
                for at, info, add in struct.iter_unpack("<QQq", data[r[4]:r[4] + r[5]]):
                    rels.append((at, info & 0xFFFFFFFF, add, symname(info >> 32)))
            yield names[i][6:], data[h[4]:h[4] + h[5]], sorted(rels)


def collected():
    """The collect_with_consumer bodies RE-002-i3912-rayon-collect stored, keyed by body digest."""
    doc = json.loads((COLLECT / "census.json").read_bytes())
    blob = (COLLECT / "bodies.bin").read_bytes()
    out = {}
    for r in doc["records"]:
        body = blob[r["source_offset"]:r["source_offset"] + r["end"] - r["start"]]
        require(digest(body) == r["source_body_sha256"], "collect bodies")
        out[r["source_body_sha256"]] = r["start"]
    return out


def extract(build):
    data, _, _, frames, shift = join.image()
    known = collected()
    parsed = [f for p in sorted(Path(build).glob(GROUP)) if p.read_bytes()[1:4] == b"ELF" for f in elf_functions(p.read_bytes())]
    reached = dict((n, known[digest(b)]) for n, b, _ in parsed if n.startswith(CALLEE) and digest(b) in known)
    blob, records = bytearray(), []
    for start, (callee, _) in sorted(TARGETS.items()):
        end = frames[start]
        target = data[start + shift:end + shift]
        found = {}
        for name, body, rels in parsed:
            if name.startswith(PREFIX) and len(body) == end - start and len(rels) == 1 and reached.get(rels[0][3]) == callee:
                res = join.compare(body, target, join.fields([r[:3] for r in rels]))
                if res["relocation_qualified"]:
                    found.setdefault(body, (name, rels, res["raw_equal_bytes"]))
        require(len(found) == 1, "one compiled body for " + hex(start))
        (body, (name, rels, equal)), = found.items()
        at = blob.find(body)
        if at < 0:
            at = len(blob)
            blob += body
        records.append(dict(
            id=f"node115-rayon-par-extend-{start:x}", start=start, end=end, symbol=name, callee_symbol=rels[0][3],
            source_offset=at, source_body_sha256=digest(body), target_body_sha256=digest(target), raw_equal_bytes=equal,
            relocations=join.fields([r[:3] for r in rels])))
    return bytes(blob), dict(target_sha256=join.NODE, bodies_sha256=digest(bytes(blob)), totals=totals(records), records=records)


def totals(records):
    return dict(fdes=len(records), bytes=sum(r["end"] - r["start"] for r in records),
                raw_equal_bytes=sum(r["raw_equal_bytes"] for r in records))


def verify(doc, blob):
    data, _, _, frames, shift = join.image()
    require(doc["target_sha256"] == join.NODE and digest(blob) == doc["bodies_sha256"], "stored digests")
    require([r["start"] for r in doc["records"]] == sorted(TARGETS), "target list")
    for r in doc["records"]:
        a, b = r["start"], r["end"]
        body, target = blob[r["source_offset"]:r["source_offset"] + b - a], data[a + shift:b + shift]
        require(frames.get(a) == b and r["symbol"].startswith(PREFIX) and r["callee_symbol"].startswith(CALLEE), "complete FDE and symbol")
        require(digest(body) == r["source_body_sha256"] and digest(target) == r["target_body_sha256"], "body digest")
        require(all(body[f["offset"]:f["offset"] + 4] == bytes(4) for f in r["relocations"]), "relocation fields")
        res = join.compare(body, target, r["relocations"])
        require(res["relocation_qualified"] and res["raw_equal_bytes"] == r["raw_equal_bytes"], "comparison")
        f, = r["relocations"]
        at = a + f["offset"]
        dest = at - f["addend"] + int.from_bytes(data[at + shift:at + shift + 4], "little", signed=True)
        require(dest == TARGETS[a][0], "referent")
    require(doc["totals"] == totals(doc["records"]), "totals")
    return doc["totals"]


def windows(doc):
    rows = []
    for i, r in enumerate(doc["records"]):
        callee, callers = TARGETS[r["start"]]
        rows.append(dict(
            id=r["id"], label=LABEL % (callee, " ".join("0x%x" % c for c in callers)) + " " + r["symbol"],
            component="foundation", dependency="vendored-crates",
            target="node115", start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=r["source_offset"], length=r["end"] - r["start"],
                        body_sha256=r["source_body_sha256"]),
            source_kind=KIND, boundary_basis="Complete .eh_frame .text FDE and complete compiler function",
            evidence=f"{REL}/census.json",
            relocations=dict(path=f"{REL}/census.json", pointer=["records", i, "relocations"])))
    return rows


def main(argv):
    if argv[:1] == ["--write"]:
        results = [extract(b) for b in argv[1:]]
        require(all(r == results[0] for r in results), "builds differ")
        (HERE / "bodies.bin").write_bytes(results[0][0])
        (HERE / "census.json").write_text(json.dumps(results[0][1], separators=(",", ":")) + "\n", encoding="utf-8")
        print(len(results), "identical builds")
    doc = json.loads((HERE / "census.json").read_bytes())
    print("verified", json.dumps(verify(doc, (HERE / "bodies.bin").read_bytes())))


if __name__ == "__main__":
    main(sys.argv[1:])
