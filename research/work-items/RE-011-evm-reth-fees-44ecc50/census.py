"""RE-011 #3918. Compare the five buffered Reth115 payload writers. MIT."""
import argparse
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PACKETS = ROOT / "research/work-items"
sys.path.insert(0, str(PACKETS / "RE-011-evm-tx-collect-1768fe0"))
import census as tx

check = tx.check
WINDOW_PREFIX = "node115-evm-reth-fees-"
PARENT = PACKETS / "RE-011-evm-reth-buffered-44f1bd0"
parent = runpy.run_path(str(PARENT / "census.py"))
dispatch = parent["dispatch"]
CALLS = dict(map=0x3D4F9A0, array=0x3D50540, key=0x41C6610, small=0x43C3C20,
             big=0x43C44C0, kind=0x3F47110, amount=0x44FCBA0, input=0x44FBB50,
             access=0x44FC880, recipient=0x44F9D70, destination=0x44F7E40,
             hashes=0x44F8AB0, blob_fee=0x44FA950, authorizations=0x44F86F0,
             reserve=0x43BD910)
GROUPS = {"price-2331e60": ("legacy", "tx2930"), "dynamic-23326f0": ("tx1559", "tx4844", "tx7702")}


def adapt(group):
    base = (PACKETS / ("RE-011-i3918-evm-vec-" + group) / "tx.rs").read_text()
    i = base.index("#[inline(never)]\nfn big(")
    j = base.index("#[inline(never)]", i+1)
    src = base[:i] + (HERE / "fees.rs").read_text() + base[j:]
    if group.startswith("price"):
        check(src.count("    let price = &t.price;") == 2, "price model")
        src = src.replace("    let price = &t.price;\n", "").replace("big(price, s)?", "fee(&t.price, s)?")
    else:
        check(src.count(", big)") == 3, "dynamic model")
        src = src.replace(", big)", ", fee)")
    return src


def test_source(src):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        Path(tmp, "tx.rs").write_text(src)
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--test", "tx.rs"], cwd=tmp, check=True)
        log = subprocess.check_output(["./tx", "--test-threads=1"], cwd=tmp).decode()
        print(*[line for line in log.splitlines() if line.startswith("test ") and line.endswith(" ok")], sep="\n")


def measure(image, obj, name, call):
    start = parent["CALLS"][name]
    f = image.extent(start)
    body, rels = dispatch.extract(obj, name)
    c = tx.compare(image, start, dict(hex=body.hex(), relocations=rels))
    sym, = [s.name for s in obj.get_section_by_name(".symtab").iter_symbols()
            if s.name.startswith(f"_ZN2tx{len(name)}{name}17h")]
    callers = tx.v.callers(image, start)
    check(call in callers and image.read(int(call, 16), 1) == b"\xe8", "envelope caller")
    calls, keys = {}, {}
    for r in rels:
        off = r["offset"]
        site = start + off
        symbol = r["object_symbol"]
        dest, = c["symbol_to_target"][symbol]
        check(body[off:off+4] == bytes(4) and r["width"] == 4 and r["addend"] == -4, "operand")
        if "data" in r:
            key = bytes.fromhex(r["data"])
            check(r["kind"] == 2 and body[off-3:off] in (b"\x48\x8d\x35", b"\x48\x8d\x15")
                  and key and image.read(int(dest, 16), len(key)) == key, "key LEA")
            keys[hex(site-3)] = (dest, key.decode())
            continue
        check(r["kind"] == 4 and body[off-1] == 0xe8, "direct call")
        if "RawVecInner" in symbol and "do_reserve_and_handle" in symbol:
            role = "reserve"
        else:
            role, = [k for k in CALLS if f"_ZN2tx{len(k)}{k}17h" in symbol]
        check(dest == hex(CALLS[role]), "call binding")
        calls[hex(site-1)] = role
    check(list(calls.values()).count("big") == (1 if name in ("legacy", "tx2930") else 2), "fees")
    return dict(name=name, start=start, end=f["end"], length=len(body), symbol=sym,
                source_body_sha256=tx.sha(body), comparison=c, relocations=rels,
                unwind=tx.unwind(obj, sym, image, f), callers=callers, calls=calls, keys=keys), body


FIELD = PACKETS / "RE-011-i3918-evm-vec-fields-233a4f0"


def access(image, records, source):
    obj = dispatch.build(source)
    body, rels = dispatch.extract(obj, "access")
    at = CALLS["access"]
    f = image.extent(at)
    c = tx.compare(image, at, dict(hex=body.hex(), relocations=rels))
    sibling, = [r for r in json.loads((FIELD / "records.json").read_bytes())["records"]
                if r["name"] == "access"]
    check(c["built_sha256"] == sibling["source_body_sha256"], "family A object")
    callers = tx.v.callers(image, at)
    incoming = [site for r in records for site, role in r["calls"].items() if role == "access"]
    check(len(incoming) == 4 and sorted(incoming) == sorted(callers), "access callers")
    calls, keys = {}, {}
    for r in rels:
        off = r["offset"]
        sym = r["object_symbol"]
        dest, = c["symbol_to_target"][sym]
        check(body[off:off+4] == bytes(4), "operand")
        if r["kind"] == 2:
            check(dest == "0x7ca600" and bytes.fromhex(r["data"]) == b"AccessList"
                  and body[off-3:off] == b"\x48\x8d\x15", "type name")
            keys[hex(at+off-3)] = (dest, "AccessList")
        elif body[off-1] == 0xe9:
            check(r["kind"] == 4 and "_ZN2tx7newtype17h" in sym and dest == "0x419b120", "tail")
            calls[hex(at+off-1)] = "newtype"
        else:
            check(r["kind"] == 4 and body[off-1] == 0xe8 and "RawVecInner" in sym
                  and "do_reserve_and_handle" in sym and dest == hex(CALLS["reserve"]), "reserve")
            calls[hex(at+off-1)] = "reserve"
    check(len(keys) == 1 and list(calls.values()) == ["newtype", "reserve", "reserve"], "edges")
    symbol, = [s.name for s in obj.get_section_by_name(".symtab").iter_symbols()
               if s.name.startswith("_ZN2tx6access17h")]
    return dict(name="access", start=at, end=f["end"], symbol=symbol, length=len(body),
                source_body_sha256=tx.sha(body), comparison=c, relocations=rels, callers=callers,
                calls=calls, keys=keys, unwind=tx.unwind(obj, symbol, image, f)), body


def census(image):
    envelope, = json.loads((PARENT / "census.json").read_bytes())["records"]
    sites = {r["role"]: r["site"] for r in envelope["jump_table"]["labels"]}
    records, bodies, sources = [], bytearray(), {}
    for group, names in GROUPS.items():
        src = adapt(group)
        sources[group] = tx.sha(src.encode())
        obj = dispatch.build(src)
        for name in names:
            record, body = measure(image, obj, name, sites[name])
            record["source_offset"] = len(bodies)
            records.append(record)
            bodies.extend(body)
    check({k for r in records for k in r["calls"].values()} == set(CALLS), "helper set")
    src = (FIELD / "tx.rs").read_text()
    sources[FIELD.name] = tx.sha(src.encode())
    field, body = access(image, records, src)
    field["source_offset"] = len(bodies)
    records.append(field)
    bodies.extend(body)
    return dict(target_sha256=tx.v.TARGET_SHA, sources=sources, records=records,
                helpers={k: image.extent(a) for k, a in dict(CALLS, newtype=0x419B120).items()}), bytes(bodies)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence = path + "/census.json"
    source = path + "/bodies.bin"
    windows = []
    for i, r in enumerate(records):
        if r["start"] == 0x44FC880:  # node115-dcopy-44fc880
            continue
        window = dict(id=WINDOW_PREFIX + format(r["start"], "x"), component="evm", target="node115",
                  label=f"Reth115 {r['name']} buffered payload MessagePack writer ({hex(r['start'])})",
                  start=r["start"], end=r["end"], target_body_sha256=r["comparison"]["target"]["sha256"],
                  source=dict(path=source, encoding="binary", offset=r["source_offset"], length=r["length"],
                              body_sha256=r["source_body_sha256"]),
                  source_kind="first-party clean-room rebuild",
                  boundary_basis="Full #115 FDE, direct caller xrefs, rustc 1.95.0 STT_FUNC, CFI and literals",
                  evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"]))
        windows.append(window)
    return dict(windows=windows, evidence_sha256={evidence: census_sha, source: bodies_sha})


def register():
    import register_census_delta
    register_census_delta.register(HERE)
    index = ROOT / "research/byte-windows.json"
    shard = ROOT / "research/byte-windows/fp-evm.json"
    doc, owner = [json.loads(p.read_bytes()) for p in (index, shard)]
    rows = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    check(len(rows) == 5, "registered payloads")
    for row in rows:
        doc["windows"].remove(row)
        owner["windows"].append(row)
    for p, data in [(index, doc), (shard, owner)]:
        style = dict(indent=2) if p.read_bytes().startswith(b"{\n") else dict(separators=(",", ":"))
        p.write_text(json.dumps(data, **style) + "\n")


def controls(image, records, bodies):
    for row in records:
        a = row["source_offset"]
        tx.controls(image, row, bodies[a:a+row["length"]])
    source = adapt("dynamic-23326f0")
    for old, new, reason in [
        ("header(s, 11)?", "header(s, 10)?", "text differs"),
        ('"maxFeePerGas"', '"MaxFeePerGas"', "unexpected data mismatch"),
        ("hashes(s, &t.hashes)?", "access(s, &t.hashes)?", "inconsistent symbol bindings"),
        ("hashes(s, &t.hashes)?", "authorizations(s, &t.hashes)?", "call binding"),
    ]:
        check(old in source, "missing mutation")
        try:
            measure(image, dispatch.build(source.replace(old, new)), "tx4844", "0x44f1ecc")
        except ValueError as exc:
            check(str(exc) == reason, str(exc))
            print("reject", new, reason)
        else:
            raise ValueError("accepted " + new)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image = tx.v.Image(tx.v.TARGET.read_bytes())
    print("RE-011 #3918 node #115", tx.v.TARGET_SHA)
    for group in GROUPS:
        test_source(adapt(group))
    test_source((FIELD / "tx.rs").read_text())
    result, bodies = census(image)
    check(census(image) == (result, bodies), "second build")
    for r in result["records"]:
        c = r["comparison"]
        print("Two builds", r["name"], hex(r["start"]), hex(r["end"]),
              c["raw_equal_bytes"], "/", r["length"], "raw equal, masked", c["masked_bytes"],
              "unmasked differences", c["unmasked_unequal_offsets"], "FDE bytes",
              len(r["unwind"]["object_fde"]) // 2, "callers", r["callers"])
        print("calls", r["calls"], "literals", r["keys"])
    controls(image, result["records"], bodies)
    for name, data in [("bodies.bin", bodies), ("census.json", (json.dumps(result, indent=2) + "\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, name + " drift")
        print(name, tx.sha(data))
    if args.register:
        register()
