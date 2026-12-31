"""RE-005 #3912. Buffered HIP-3 proxy serializers, including their field callees."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
PACKETS = HERE.parent
JSON, RMP = 0x28C0B10, 0x28C1180
# Whole FDE size, FDE, LSDA, trailing object CFI padding, dispatch table.
CASES = {
    JSON: (1645, 0x1155460, 0x240730, 4, 0x5FBDBC),
    RMP: (1725, 0x11554A4, 0x2407AC, 0, 0x5FBDD8),
}
# In physical call-site order: assets, cancel, order, destination, amount.
WRITERS = {
    JSON: (0x25C1D30, 0x250D8A0, 0x2D43980, 0x25C2440, 0x25C10E0),
    RMP: (0x25C19C0, 0x250DF00, 0x2D43420, 0x25C0850, 0x25C0CC0),
}
SLOTS = {
    "_rjem_malloc": (0x64DF480, 0x6355830),
    "_rjem_sdallocx": (0x64DF4A0, 0x635DE30),
    "handle_alloc_error": (0x64DF490, 0x141E251),
    "handle_error": (0x64DF498, 0x141E264),
    "panic_in_cleanup": (0x64DF4C0, 0x1680CAB),
}
CANCEL = PACKETS / "RE-005-hip3-cancel-250d8a0"
ORDER = PACKETS / "RE-010-alt-action-serializers"


def objects(R, folder):
    funcs = {}
    for path in sorted(folder.glob("*.rcgu.o")):
        if path.read_bytes()[:4] != b"\x7fELF":
            continue
        for symbol, body, fields in R.read_object(path)[0]:
            funcs.setdefault(symbol, []).append((path, body, fields))
    return funcs


def proxies(funcs):
    return sorted((len(body), name, path, body, refs)
                  for name in funcs if "..Hip3StarProxyOperation$GT$9serialize" in name
                  for path, body, refs in funcs[name])


def collect(build, env):
    R, U, OBJ, image = (env[k] for k in ("R", "U", "OBJ", "image"))
    funcs = objects(R, build / "cgu4")
    controls = proxies(objects(R, build / "cgu2"))
    accepted, frames, helpers = {}, {}, {}
    for start, (size, name, path, body, fields) in zip(CASES, proxies(funcs), strict=True):
        assert size == CASES[start][0]
        accepted[start] = (name, body, fields), "literals"
        (_, raw, _, cie, cfi, lsda), = [r for r in U.object_frames(OBJ.Object(path.read_bytes()), {size})
                                        if r[0] == name]
        assert body == raw
        frames[hex(start)] = dict(cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex())
        for q, (kind, symbol) in fields:
            if q["kind"] != 4 or symbol == "_Unwind_Resume":
                continue
            assert kind == "symbol"
            # Resolve local definitions before considering another codegen unit.
            (_, text, refs), = [x for x in funcs[symbol] if x[0] == path] or funcs[symbol]
            key = hex(image.operand(start, q["offset"]))
            info = dict(symbol=R.short(symbol), body=text.hex(), fields=[f for f, _ in refs])
            assert helpers.setdefault(key, info) == info
    records, blob = R.records(image, accepted, b"")
    for row in records:
        a = row["start"]
        source = accepted[a][0][1]
        row.update(target_body_sha256=R.digest(image.body(a)),
                   operands=[image.operand(a, q["offset"]) for q in row["relocations"]],
                   result=R.compare(source, image.body(a), row["relocations"]))
    return dict(target_sha256=R.SHA, records=records, frames=frames, helpers=helpers,
                controls=[dict(size=n, sha256=R.digest(b)) for n, _, _, b, _ in controls]), blob


def independent(R, image):
    # The standalone probe and the full Action model inline different parts of
    # cancel and order. Compare previously recovered bodies at their own VAs.
    rebuilt = {}
    for i, folder, filename in ((1, CANCEL, "census.json"), (2, ORDER, "comparison.json")):
        doc = json.loads((folder / filename).read_bytes())
        assert doc["target_sha256"] == R.SHA
        source = (folder / "bodies.bin").read_bytes()
        for dest in (targets[i] for targets in WRITERS.values()):
            (row,) = [r for r in doc["records"] if r["start"] == dest]
            assert row["end"] == image.ends[dest]
            b = source[row["source_offset"]:][:row["end"]-dest]
            assert R.digest(b) == row["source_body_sha256"]
            assert R.compare(b, image.body(dest), row["relocations"])["relocation_qualified"]
            rebuilt[dest] = R.short(row["symbol"])
    return rebuilt


def operands(row, text):
    """Check all PC-relative destinations, even bytes ignored by the RELA comparison."""
    a = row["start"]
    assert len(text) == CASES[a][0] and len(row["operands"]) == 56
    for field, expected in zip(row["relocations"], row["operands"], strict=True):
        p = field["offset"]
        assert field["width"] == 4 and field["addend"] == -4
        assert a + p + 4 + struct.unpack_from("<i", text, p)[0] == expected


def verify(doc, blob, env):
    R, U, frames, image = (env[k] for k in ("R", "U", "frames", "image"))
    assert doc["target_sha256"] == R.SHA and len(blob) == 3370
    rows = doc["records"]
    assert [r["start"] for r in rows] == list(CASES)
    assert [r["size"] for r in doc["controls"]] == [1643, 1723]
    print(R.SHA, "two-unit controls", doc["controls"])
    print(R.measure(image, rows, blob))
    separate = independent(R, image)
    checked = set()
    for row in rows:
        a = row["start"]
        size, fde, lsda_va, padding, table = CASES[a]
        assert row["end"] == a + size and "..Hip3StarProxyOperation$GT$9serialize" in row["symbol"]
        target = image.body(a)
        assert R.digest(target) == row["target_body_sha256"]
        source = blob[row["source_offset"]:][:size]
        rel = row["relocations"]
        result = R.compare(source, target, rel)
        assert result == row["result"] and result["relocation_qualified"]
        print(hex(a), hex(a+size), json.dumps(result, separators=(",", ":"), sort_keys=True))
        native = frames.get(a)
        assert (native["size"], native["fde"], native["lsda"]) == (size, fde, lsda_va)
        cie, code, lsda = (bytes.fromhex(doc["frames"][hex(a)][k]) for k in ("cie", "cfi", "lsda"))
        assert len(lsda) == 124 and U.compare(native, frames.read, cie, code, lsda) == padding
        print("FDE", hex(fde), "extra object CFI nops", padding, "LSDA", hex(lsda_va), len(lsda))
        operands(row, target)
        assert row["operands"][0] == table and row["refers"][0][0] == "table"
        assert len(row["refers"][0][1]) == 7
        print("dispatch", hex(table), row["refers"][0][1])
        calls = []
        for q, (kind, value), dest in zip(rel, row["refers"], row["operands"], strict=True):
            if kind != "symbol":
                assert q["kind"] == 2 and R.refers(image, a, q["offset"], (kind, value))
                continue
            if q["kind"] == 9:
                (slot,) = [s for name, s in SLOTS.items() if name in value]
                assert slot == (dest, image.pointers[dest])
                continue
            assert q["kind"] == 4
            if value == "_Unwind_Resume":
                assert dest == 0x63F0A50
                continue
            info = doc["helpers"][hex(dest)]
            assert info["symbol"] == value
            if "drop_in_place" not in value:
                calls.append(dest)
            else:
                assert dest in (0x230CA40, 0x25F9E80, 0x292E600)
            if dest in checked:
                continue
            checked.add(dest)
            text = bytes.fromhex(info["body"])
            if dest in separate:
                assert separate[dest] == value and len(text) != len(image.body(dest))
                print("other build", hex(dest), "local", len(text), "independently verified", len(image.body(dest)))
            else:
                m = R.compare(text, image.body(dest), info["fields"])
                assert m["relocation_qualified"]
                print("same build", hex(dest), "raw", m["raw_equal_bytes"], "fixed", m["non_relocation_bytes"])
        assert tuple(calls) == WRITERS[a]
        assert not U.same_text(source[:-1], bytes(size), target)
        for off in (0, *row["refers"][0][1]):
            bad = bytearray(source)
            bad[off] ^= 1
            assert not R.compare(bad, target, rel)["relocation_qualified"]
    assert {hex(d) for d in checked} == set(doc["helpers"]) and len(checked) == 13
    print("Verified both seven-way tables and 112 destinations. Rejected truncation and 16 fixed-byte changes.")


def main():
    if not __debug__:
        raise SystemExit("verification requires assertions")
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    if args.write and not args.build:
        ap.error("--write needs both codegen-unit builds")
    env = runpy.run_path(str(PACKETS / "RE-005-i3912-json-action-readers/check.py"))
    meta, data = HERE / "comparison.json", HERE / "bodies.bin"
    if args.build:
        doc, blob = collect(args.build, env)
        verify(doc, blob, env)
        if args.write:
            meta.write_text(json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n")
            data.write_bytes(blob)
        else:
            assert doc == json.loads(meta.read_bytes()) and blob == data.read_bytes()
    else:
        verify(json.loads(meta.read_bytes()), data.read_bytes(), env)


if __name__ == "__main__":
    main()
