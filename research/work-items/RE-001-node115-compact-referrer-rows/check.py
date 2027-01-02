"""RE-001 #3929. Verify referrer_states row serializers in the compact fee tracker."""
import csv
import json
from pathlib import Path
import runpy
import re
import struct
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
base = runpy.run_path(str(ITEMS/"RE-004-fees-referrer-row/census.py"))
from vaults_registry_i3925 import load, upsert_windows
from byte_progress import digest

target, pretty = base["target"], base["pretty"]
KEYS = {b"c": 0x7b9af8, b"n": 0x7b9b11, b"s": 0x7b9b41, b"b": 0x7b9b3b, b"n_per_bucket": 0x7b9de2}
EDGE = {
    "write_map_len": (0x3d4f9a0, 0x3d4f6d0), "write_array_len": (0x3d50540, 0x3d50270),
    "write_str": (0x41c6610, 0x41c6110), "write_uint": (0x3d51450, 0x3d517e0),
    "do_reserve_and_handle": (0x43bd910, None), "_Unwind_Resume": (0x63f0a50,)*2,
    "collect_seq": (0x4164080, 0x4191f60), "PartialEq": (0x3d246e0,)*2,
    "drop_in_place": (0x452c110,)*2,
}
ROWS = [(0x3c1f7c0, 1468, 0x414f7c4, 444), (0x3c1fd80, 968, 0x414f8c1, 424)]


def inspect(left, right):
    data = Path(target.BINARY).read_bytes()
    sha = target.check_digest(data)
    img = target.Image(data)
    fs = target.Fdes(img)
    tools = pretty.image_tools(data)
    read = tools[0]
    base["references"](data, tools, fs)
    state = fs.range_of(0x3c1450c)["start"]
    if not (read(0x3c1450c, 7) == b"\x48\x8d\x35"+struct.pack("<i",0x7b9cba-0x3c14513)):
        raise AssertionError()
    if not (read(0x7b9cba, 15) == b"referrer_states"):
        raise AssertionError()
    if not (read(0x3c1452a, 7) == bytes.fromhex("498db7d0080000")):
        raise AssertionError()
    parent = 0x414f2d0
    edges = [(state, 0x3c145c5, parent), (0x4191f60, 0x4192308, 0x3c1f260),
             (0x4191f60, 0x419219e, 0x41bcd10), (0x41bcd10, 0x41bce48, 0x3c1f100)]
    edges.extend((parent, site, a) for a, _, site, _ in ROWS)
    for caller, site, dest in edges:
        if not ((site, dest) in base["calls"](img, fs, caller)):
            raise AssertionError()
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as src:
        scope = {r[0]: r[1:] for r in csv.reader(src, delimiter="\t") if not r[-1]}
    candidates = base["extract"](left)
    repeat = base["extract"](right)
    for _, length, _, _ in ROWS:
        x, y = candidates[length], repeat[length]
        if not (x[:2] == y[:2] and x[3:] == y[3:]):
            raise AssertionError()
        for f, g in zip(x[2], y[2], strict=True):
            def stable(field):
                return dict(field, symbol=re.sub(r"\.llvm\.[0-9]+$", "", field["symbol"]))
            if not (stable(f) == stable(g)):
                raise AssertionError()
    control = base["extract"](left+"-old")
    if not (control == base["extract"](right+"-old")):
        raise AssertionError()
    # Parameterize the original checker with the destinations for this placement.
    bind = base["bind"]
    bind.__globals__.update(KEYS=KEYS, EDGE=EDGE)
    blob, records = b"", []
    for i, (va, size, site, changed) in enumerate(ROWS):
        frame = fs.range_of(va)
        if not (scope[hex(va)][:2] == [hex(va+size), str(size)]):
            raise AssertionError()
        if not (frame["start"] == va and frame["end"] == va+size):
            raise AssertionError()
        sym, body, fields, obj, cie, lsda = candidates[size]
        if not (len(body) == size and "10Serializer"+("I" if i == 0 else "QI")+"NtNt" in sym):
            raise AssertionError()
        raw = read(va, size)
        bound = bind(fields, i, fs, read)
        if not (base["calls"](img, fs, va) == [(va+f["offset"]-1, f["symbol_va"]) for f in bound if f["kind"] == 4]):
            raise AssertionError()
        mask = [{k:f[k] for k in ("offset","width","kind","addend","label")} for f in bound]
        stats = pretty.compare(body, raw, mask)
        if not (stats["relocation_qualified"]):
            raise AssertionError()
        old = control[size][1]
        if not ([x["offset"] for x in control[size][2]] == [x["offset"] for x in fields]):
            raise AssertionError()
        negative = pretty.compare(old, raw, mask)
        if not (negative["non_relocation_difference_offsets"] == [changed, changed+1]):
            raise AssertionError()
        if not (old[changed:changed+2] == b"\x01\x75" and body[changed:changed+2] == b"\x00\x74"):
            raise AssertionError()
        placed = bytearray(body)
        for field in bound:
            pos = field["offset"]
            struct.pack_into("<i", placed, pos, field["symbol_va"]-va-pos-4)
        if not (placed == raw):
            raise AssertionError()
        for j in range(size):
            bad = bytearray(raw)
            bad[j] ^= 1
            if not (bad != placed):
                raise AssertionError()
        unwind = base["unwind"](frame, obj, cie, lsda, tools)
        records.append(dict(start=va, end=va+size, symbol=sym, source_offset=len(blob),
                            source_body_sha256=digest(body), target_body_sha256=digest(raw),
                            target_hex=raw.hex(), comparison=stats, control=negative,
                            control_sha256=digest(old), repeat_symbols=[f["symbol"] for f in repeat[size][2]], relocations=mask, bindings=bound,
                            frame=unwind, caller_site=site))
        blob += body
    return blob, dict(target_sha256=sha, records=records, edges=edges, key_va=0x7b9cba)


def register(doc, blob, report):
    if not (HERE.parent == ITEMS):
        raise AssertionError()
    src, ev = str(HERE/"bodies.bin"), str(HERE/"comparison.json")
    windows = []
    existing = load()["windows"]
    for i, r in enumerate(doc["records"]):
        a = r["start"]
        key = f"node115-fees-compact-referrer-{a:x}"
        for w in existing:
            if w["target"] == "node115" and w["start"] < r["end"] and w["end"] > a:
                if not (w["id"] == key):
                    raise AssertionError()
        label = "referrer_states row MessagePack into "+("borrowed Vec" if i else "owned Vec")
        windows.append(dict(id=key, component="fees", target="node115",
                            start=a, end=r["end"], evidence=ev, label=label,
                            boundary_basis="Complete FDE and post-ThinLTO STT_FUNC with matching unwind",
                            source_kind="Rust 1.95.0 ThinLTO derived Referrer Serialize",
                            source=dict(path=src, offset=r["source_offset"], length=r["end"]-a,
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            target_body_sha256=r["target_body_sha256"],
                            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    upsert_windows(windows, shard="research/byte-windows/fp-fees.json",
                   evidence={src: digest(blob), ev: digest(report)})


if __name__ == "__main__":
    if not (__debug__ and sys.argv[3:] in ([], ["--write"], ["--register"])):
        raise AssertionError()
    if not (sys.argv[1] != sys.argv[2]):
        raise AssertionError()
    blob, doc = inspect(*sys.argv[1:3])
    report = (json.dumps(doc, indent=1)+"\n").encode()
    for name, content in [("bodies.bin", blob), ("comparison.json", report)]:
        if sys.argv[3:] == ["--write"]:
            (HERE/name).write_bytes(content)
        if not ((HERE/name).read_bytes() == content):
            raise AssertionError()
        print(name, digest(content))
    print("Linux x86-64 #115", doc["target_sha256"])
    for r in doc["records"]:
        stat = r["comparison"]
        print(hex(r["start"]), hex(r["end"]), stat["raw_equal_bytes"], "raw,",
              stat["non_relocation_bytes"], "stable,", len(r["bindings"]), "fields, old differences",
              r["control"]["non_relocation_difference_offsets"])
    print("Both builds agree. All byte mutations rejected after placement.")
    if sys.argv[3:] == ["--register"]:
        register(doc, blob, report)
