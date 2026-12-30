"""RE-005 #3912. Action via serde's unsigned byte visitor.
Adapted from the MIT RE-005-i3912-rmp-action-input comparison.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
shared = runpy.run_path(str(PACKETS / "RE-005-i3912-json-action-readers/check.py"))
R, U, OBJ, frames, image, base = (shared[k] for k in ("R", "U", "OBJ", "frames", "image", "base"))

# extent, FDE, first call operand, destination, jump table, callers and opcodes
CASES = {
    0x2bd8480: (9011, 0xd855d4, 86, 0x21d1c80, 0x609d90, [(0x18138b0, 0x1813973)]),
}


def collect(root):
    folder = root / "input"
    fs = R.read_objects(folder)
    files, funcs = {}, {}
    for path in sorted(folder.glob("*.rcgu.o")):
        if path.read_bytes()[:4] != b"\x7fELF":
            continue
        for name, b, ops in R.read_object(path)[0]:
            files[name] = path
            funcs.setdefault(name, []).append((b, ops))
    for name, b, ops in fs:
        if name in funcs and len(funcs[name]) == 1:
            funcs[name] = [(b, ops)]

    def callee(name, dst, save=False):
        (x, refs), = funcs[name]
        fields = [q for q, _ in refs]
        t = image.body(dst)
        info = dict(symbol=R.short(name), address=dst, source=R.digest(x), target=R.digest(t),
                    length=len(x), extent=len(t))
        if len(x) == len(t):
            m = R.compare(x, t, fields)
            info["differences"] = len(m["non_relocation_difference_offsets"])
            if not info["differences"]:
                info["bad_data"] = sum(R.refers(image, dst, q["offset"], ref) is False for q, ref in refs)
        if save:
            info.update(body=x.hex(), fields=fields,
                        refs=[[k, R.short(v) if k == "symbol" else v] for _, (k, v) in refs])
        return info

    accepted, details = {}, {}
    for a, (size, _, off, dest, _, _) in CASES.items():
        token = "Visitor8visit_u8"
        item, = [f for f in fs if "..Action$GT$11deserialize17" in f[0] and len(f[1]) == size
                 and any(q["offset"] == off and token in v for q, (_, v) in f[2])]
        name, b, ops = item
        accepted[a] = item, "literals"
        (_, raw, _, cie, cfi, lsda), = [r for r in U.object_frames(OBJ.Object(files[name].read_bytes()), {size})
                                       if r[0] == name]
        assert raw == b and lsda is None
        calls = {str(q["offset"]): callee(v, image.operand(a, q["offset"]), q["offset"] == off)
                 for q, (k, v) in ops if q["kind"] == 4}
        first, = [v for q, (_, v) in ops if q["offset"] == off]
        (_, child), = funcs[first]
        row = dict(name=name, calls=calls, cie=cie.hex(), cfi=cfi.hex(), target=R.digest(image.body(a)),
                   result=R.compare(b, image.body(a), [q for q, _ in ops]))
        data, fmt = shared["data_refs"](folder, first, [33])["33"]
        row["vtable"] = data
        row["support"] = [callee(fmt, 0x21d5f00, True)]
        for q, (kind, v) in child:
            if kind == "symbol":
                address = image.operand(dest, q["offset"])
                row["support"].append(callee(v, image.pointers.get(address, address), True))
        row["controls"] = []
        for other, x, refs in fs:
            if "..Action$GT$11deserialize17" in other and other != name:
                p, v = next((q["offset"], v) for q, (k, v) in refs if q["kind"] == 4)
                row["controls"].append([other, len(x), R.digest(x), p, R.short(v)])
        row["controls"].sort()
        details[hex(a)] = row
    records, blob = R.records(image, accepted, b"")
    return dict(R.pack(records), details=details), blob


def verify_helper(h):
    x = bytes.fromhex(h["body"])
    a = h["address"]
    assert R.digest(x) == h["source"] and R.digest(image.body(a)) == h["target"]
    assert len(x) == h["length"] == h["extent"] == len(image.body(a))
    assert R.compare(x, image.body(a), h["fields"])["relocation_qualified"]
    assert all(R.refers(image, a, q["offset"], w) is not False
               for q, w in zip(h["fields"], h["refs"], strict=True))
    print(hex(a), len(x), "qualified", h["symbol"][-52:])


def byte_case(row, first):
    assert "Visitor8visit_u8" in first["symbol"] and first["length"] == 119
    assert image.at(0x1813969, 10).hex() == "410fb67500488d7c2440"
    assert image.at(0x2bd848a, 2).hex() == "89f2"
    assert image.at(0x21d1c88, 13).hex() == "0fb6c24889442440c644243801"
    verify_helper(first)
    assert [image.operand(0x21d1c80, r["offset"]) for r in first["fields"]] == [
        0x642af38, 0x64dfed0, 0x2d49fb0, 0x44f07a, 0x18be120]
    assert image.at(0x642af38, 32).hex() == row["vtable"]
    assert image.pointers[0x642af38+24] == 0x21d5f00 and image.pointers[0x64dfed0] == 0x5c4f380
    assert [h["address"] for h in row["support"]] == [0x21d5f00, 0x5c4f380, 0x2d49fb0, 0x18be120]
    assert "Expected$GT$3fmt" in row["support"][0]["symbol"]
    assert [h["symbol"] for h in row["support"][1:]] == [v for k, v in first["refs"] if k == "symbol"]
    for h in row["support"]:
        verify_helper(h)
    for _, size, digest, p, callee in row["controls"]:
        assert size != CASES[0x2bd8480][0] and len(digest) == 64
        print("alternate Action", size, digest, p, callee[-55:])
    assert {(size, p) for _, size, _, p, _ in row["controls"]} == {(121, 55), (9009, 84), (9014, 89)}
    assert all({89: "any_inner", 84: "ContentDeserializer", 55: "6custom"}[p] in name
               for _, _, _, p, name in row["controls"])


def check(doc, blob):
    records = R.unpack(doc)
    assert doc["target_sha256"] == R.SHA and [r["start"] for r in records] == list(CASES)
    assert len(blob) == 9011 and not R.reused(records)
    print(R.SHA, R.measure(image, records, blob))
    for r in records:
        a = r["start"]
        n, fde, off, dest, jump, sites = CASES[a]
        b, target = blob[r["source_offset"]:][:n], image.body(a)
        row, fr = doc["details"][hex(a)], frames.get(a)
        assert R.digest(target) == row["target"] and fr["fde"] == fde and fr["size"] == n
        assert U.compare(fr, frames.read, bytes.fromhex(row["cie"]), bytes.fromhex(row["cfi"]), None) == 0
        assert "..Action$GT$11deserialize" in r["symbol"] == R.short(row["name"])
        for parent, site in sites:
            assert parent < site < image.ends[parent]-4 and image.at(site, 1) == b"\xe8"
            assert image.operand(site, 1) == a
        rel = r["relocations"]
        assert Counter(q["kind"] for q in rel) == {2: 183, 4: 93, 9: 8}
        assert len(row["calls"]) == 93
        m = R.compare(b, target, rel)
        assert m == row["result"] and m["relocation_qualified"]
        print(hex(a), n, "raw", m["raw_equal_bytes"], "fixed", m["equal_non_relocation_bytes"],
              "FDE", hex(fde), "CFI equal, no LSDA")
        totals = Counter()
        for q, (kind, v) in zip(rel, r["refers"], strict=True):
            p = q["offset"]
            d = image.operand(a, p)
            assert q["width"] == 4 and q["addend"] == -4
            if q["kind"] == 2:
                assert R.refers(image, a, p, (kind, v))
                if kind == "table":
                    assert d == jump and len(v) == 92 and all(0 <= delta < n for delta in v)
                    table = v
                    wrong = v.copy()
                    wrong[27], wrong[79] = v[79], v[27]
                    assert not R.refers(image, a, p, (kind, wrong))
            elif q["kind"] == 9:
                assert v == "memcpy" and d == 0x64df508 and b[p-2:p] == b"\xff\x15"
            else:
                c = row["calls"][str(p)]
                assert kind == "symbol" and v == c["symbol"] and d == c["address"] and b[p-1] == 232
                assert len(image.body(d)) == c["extent"] and R.digest(image.body(d)) == c["target"]
                if c["length"] != c["extent"]:
                    totals["size gap"] += 1
                elif c["differences"] or c["bad_data"]:
                    totals["code or data gap"] += 1
                else:
                    totals["qualified"] += 1
        print("direct", dict(totals), "table", hex(jump), "183 data, 8 memcpy")
        for i, addr, label in [(27, 0x452780, "SpotDeployAction"), (79, 0x5ff9d5, "UserOutcomeAction")]:
            p = table[i] + 3
            assert image.operand(a, p) == addr and image.at(addr, len(label)) == label.encode()
            assert not R.refers(image, a, p, ("bytes", label.swapcase().encode().hex()))
        first = row["calls"][str(off)]
        assert first["address"] == dest
        byte_case(row, first)
        for i in (0, off-1, table[27], table[79]+8, n-1):
            bad = bytearray(b)
            bad[i] ^= 1
            assert not R.compare(bad, target, rel)["relocation_qualified"]
        assert not U.same_text(b[:-1], bytes(n), target)
        print("extent, table and code controls passed")


def register(doc):
    assert HERE.parent == PACKETS.resolve()
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    R.PREFIX = "node115-aw-action-u8-"
    readers = [r for r in R.unpack(doc) if r["start"] in CASES]
    assert R.register(image, readers) == (1, 9011)
    pins = json.loads((R.ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))["evidence_sha256"]
    for name in ("bodies.bin", "comparison.json"):
        pins[R.REL + "/" + name] = R.digest((HERE / name).read_bytes())
    base["replace_windows"](R.ROOT, {}, pins)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path, metavar="BUILD")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()
    meta, data = HERE / "comparison.json", HERE / "bodies.bin"
    if args.build:
        doc, blob = collect(args.build)
        check(doc, blob)
        if args.write:
            meta.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
            data.write_bytes(blob)
        assert json.loads(meta.read_text(encoding="utf-8")) == doc and data.read_bytes() == blob
    else:
        doc = json.loads(meta.read_text(encoding="utf-8"))
        check(doc, data.read_bytes())
    if args.register:
        register(doc)
