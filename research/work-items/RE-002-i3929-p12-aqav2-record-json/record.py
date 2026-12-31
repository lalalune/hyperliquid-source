"""Aqav2TokenInfo pretty JSON writer and its history-row writer of node #115, rebuilt from src/main.rs.

record.py --write OBJDIR | --register | --verify [--rebuild OBJDIR] | --check OBJDIR
OBJDIR is the target directory of a RUSTFLAGS=-Csave-temps release build of this crate (see README Replay).
The comparison is tools/byte_progress.compare through RE-008-alt-state-decoders/census.py.
"""
import argparse, glob, hashlib, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-008-alt-state-decoders"))
import census as C

C.HERE = HERE
CRATE = "p12_aqav2_json"
INFO = ("Serialize for Aqav2TokenInfo, serde_json Serializer<&mut Vec<u8>, PrettyFormatter> (keys tes trs tea erc ie wo ts h; "
        "tes/trs primitive-types H160, tea/erc alloy Address, ie bool, ts u64; wo/h row types are layout stand-ins)")
HISTORY = ("Serialize for the Aqav2TokenInfo h row, serde_json Serializer<&mut Vec<u8>, PrettyFormatter> "
           "(keys s r i a: u64, f64, u64, bool; the row type name is not established)")
TARGETS = [(0x2928940, "info"), (0x29299e0, "history"), (0x3c462e0, "info"), (0x3c47140, "history"),
           (0x5a2ae40, "info"), (0x5a2bd40, "history")]
PATTERN = {"info": CRATE + "..aq..Info$GT$9serialize", "history": CRATE + "..aq..History$GT$9serialize"}
LABEL = {"info": INFO, "history": HISTORY}


def functions(objdir):
    out = []
    for p in sorted(glob.glob(f"{objdir}/release/deps/{CRATE}-*.{CRATE}.*-cgu.*.rcgu.o")):
        o = C.Obj(p)
        out += [(o, f) for f in o.funcs if any(pat in f[0] for pat in PATTERN.values())]
    return out


def callees(t, a, fn):
    out = []
    for off, kind, sym, addend in fn[2]:
        if kind == 4:
            dest = a + off + 4 + struct.unpack("<i", t.read(a + off, 4))[0]
            out.append((off, sym.name, dest))
    return out


def write(objdir):
    t = C.Target()
    funcs = functions(objdir)
    pool, rows, offsets = b"", [], {}
    for a, kind in sorted(TARGETS):
        e = t.fde[a]
        target = t.read(a, e - a)
        hits = []
        for o, f in funcs:
            if PATTERN[kind] not in f[0]:
                continue
            rel = [{"offset": off, "type": k, "addend": ad} for off, k, s, ad in f[2]]
            if len(f[1]) == e - a and C.byte_progress.compare(f[1], target, rel)["relocation_qualified"]:
                hits.append((o, f, rel))
        (o, f, rel), = hits
        counts, bad, text = C.operand_check(t, o, f, a)
        assert not bad, (hex(a), bad)
        names = callees(t, a, f)
        assert all(d in t.fde for _, _, d in names), (hex(a), names)
        r = C.byte_progress.compare(f[1], target, rel)
        if f[1] not in offsets:
            offsets[f[1]] = len(pool)
            pool += f[1]
        rows.append({"start": a, "end": e, "component": "foundation",
                     "dependency": None,
                     "symbol": LABEL[kind], "mangled": f[0], "kind": kind,
                     "offset": offsets[f[1]], "body_sha256": hashlib.sha256(f[1]).hexdigest(),
                     "target_body_sha256": hashlib.sha256(target).hexdigest(),
                     "raw_equal_bytes": r["raw_equal_bytes"], "relocations": rel,
                     "operands": dict(sorted(counts.items())),
                     "literals": sorted({x.decode("latin1") for x in text}),
                     "callees": [{"offset": off, "symbol": n, "target": hex(d)} for off, n, d in names]})
        print(hex(a), kind, e - a, "raw-equal", r["raw_equal_bytes"], "operands", dict(counts),
              "literals", sorted({x.decode("latin1") for x in text}))
        print("   callees", [(n[:60], hex(d)) for _, n, d in names])
    (HERE / "bodies.bin").write_bytes(pool)
    doc = {"crate": CRATE, "windows_total": len(rows), "bytes_total": sum(w["end"] - w["start"] for w in rows),
           "raw_equal_bytes": sum(w["raw_equal_bytes"] for w in rows), "windows": rows}
    (HERE / "census.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + chr(10))
    print("windows", doc["windows_total"], "bytes", doc["bytes_total"], "raw-equal", doc["raw_equal_bytes"],
          "distinct compiled bodies", len(offsets))


def check(objdir):
    """Control mode: for every target, how many bodies of this build qualify and the sizes of the named candidates."""
    t = C.Target()
    funcs = functions(objdir)
    for a, kind in sorted(TARGETS):
        e = t.fde[a]
        target = t.read(a, e - a)
        sizes, ok = [], 0
        for o, f in funcs:
            if PATTERN[kind] not in f[0]:
                continue
            sizes.append(len(f[1]))
            rel = [{"offset": off, "type": k, "addend": ad} for off, k, s, ad in f[2]]
            ok += len(f[1]) == e - a and C.byte_progress.compare(f[1], target, rel)["relocation_qualified"]
        print(hex(a), kind, e - a, "candidate sizes", sorted(sizes), "qualifying", ok)


def verify(objdir=None):
    doc = C.verify()
    t = C.Target()
    for w in doc["windows"]:
        for c in w["callees"]:
            a = w["start"] + c["offset"]
            assert hex(a + 4 + struct.unpack("<i", t.read(a, 4))[0]) == c["target"]
    if objdir:
        funcs = {f[0]: f[1] for _, f in functions(objdir)}
        pool = (HERE / "bodies.bin").read_bytes()
        for w in doc["windows"]:
            assert funcs[w["mangled"]] == pool[w["offset"]:w["offset"] + w["end"] - w["start"]], hex(w["start"])
    print("verified", doc["windows_total"], "windows", doc["bytes_total"], "bytes", doc["raw_equal_bytes"], "raw-equal")
    return doc


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--write", metavar="OBJDIR")
    p.add_argument("--register", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--rebuild", metavar="OBJDIR")
    p.add_argument("--check", metavar="OBJDIR")
    a = p.parse_args()
    if a.write:
        write(a.write)
    if a.register:
        C.register()
    if a.verify:
        verify(a.rebuild)
    if a.check:
        check(a.check)
