"""Rebuild two query result destructors and follow their node #115 unwind edges."""
import argparse
import copy
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

def _strict_object_pairs_268_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HARNESS = HERE.parent / "RE-015-node115-info-api-identity-batch-10"
MAP = HERE.parent / "RE-015-node115-info-api-query-map/query-map.json"
spec = importlib.util.spec_from_file_location("handler", HARNESS / "verify.py")
handler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(handler)
require, sha = handler.require, handler.sha
TARGET = dict(path=handler.NODE, sha256=handler.SHA)
SLOT = 0x64DF4A0
BUILD = ["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "-p", "tikv-jemallocator"]
RUSTC = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
         "-Ccodegen-units=1", "-Clto=thin", "-Csave-temps"]
# arm, outer LEA, poll call, two wrapper calls, (landing pad, destructor call) pairs
PATHS = {
    "spotMeta": (4, 0x297DE7E, 0x2979976, (0x29D9DEA, 0x29DA58E),
                 ((0x2A49C4F, 0x2A49C57), (0x2A49C4D, 0x2A49C69))),
    "gossipPriorityAuctionStatus": (51, 0x2980CC4, 0x2978399, (0x29B2769, 0x29B2F72),
                                    ((0x2A57F39, 0x2A57F3F), (0x2A57F4E, 0x2A57F59),
                                     (0x2A57F6B, 0x2A57F71))),
}
DROPS = {
    "spotMeta": (0x29EF790, 0x29EF887, "_ZN4core3ptr31drop_in_place$LT$main..Spot$GT$", (32, 97, 121, 233)),
    "gossipPriorityAuctionStatus": (0x29E7C40, 0x29E7C83,
                                   "_ZN4core3ptr62drop_in_place$LT$core..option..Option$LT$main..Auction$GT$$GT$",
                                   (32, 61)),
}


def rel32(node, field):
    return field + 4 + struct.unpack("<i", node.read(field, 4))[0]


def witnesses(node):
    query = json.loads(MAP.read_bytes(), object_pairs_hook=_strict_object_pairs_268_0134)
    require(query["target_sha256"] == handler.SHA, "query map")
    frames = {f["start"]: f for f in handler.eh_frame_records(node.data)[1]}
    slots = node.pointers()
    proofs = {}
    for method, (index, lea, call, calls, pads) in PATHS.items():
        start, end, _, _ = DROPS[method]
        require(frames[start]["end"] == end and frames[start]["lsda"] is None, "leaf FDE")
        arm = query["arms"][index]
        require((arm["arm"], arm["name"]) == (index, method), "method")
        inner, = arm["inner"]
        wrapper, = inner["wrappers"]
        closure, = wrapper["closures"]
        outer, table, poll, lock, work = [int(x, 16) for x in
            (arm["outer_poll"], inner["vtable"], inner["poll"], wrapper["fde"], closure["fde"])]
        require(outer <= lea < node.fdes[outer] - 6 and node.read(lea, 3) == b"\x48\x8d\x05" and
                rel32(node, lea + 3) == table and slots[table + 24] == poll, "vtable")
        sites = handler.call_sites(node.read(frames[work]["lsda"], 1024))
        edges = [(poll, call, lock)] + [(lock, c, work) for c in calls] + [(work, c, start) for _, c in pads]
        for parent, site, child in edges:
            require(parent <= site <= node.fdes[parent] - 5 and node.read(site, 1) == b"\xe8" and
                    rel32(node, site + 1) == child, "query call")
        paths = []
        for pad, site in pads:
            require(any(work + row[2] == pad and row[3] == 0 for row in sites), f"pad {pad:#x}")
            paths.append(dict(pad=pad, call=site, prefix=node.read(pad, site - pad).hex()))
        proofs[method] = dict(arm=index, lea=lea, vtable=table, calls=[list(e) for e in edges],
                              unwind=paths, sites=sites,
                              caller_hashes={hex(p): sha(node.read(p, node.fdes[p] - p))
                                             for p in (outer, poll, lock, work)})
    return proofs


def compile_model(deps, control):
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    args = [*RUSTC, "-L", f"dependency={deps}", "--extern", f"tikv_jemallocator={lib}"]
    if control:
        args += ["--cfg", "wrong_stride"]
    result = {}
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        subprocess.run([*args, HERE / "main.rs"], cwd=tmp, check=True)
        for obj in Path(tmp).glob("main.main*.o"):
            raw = obj.read_bytes()
            for names, code, fields in handler.object_functions(raw):
                name = handler.batch9.numbered(names[0], {})
                if name in [r[2] for r in DROPS.values()]:
                    require(name not in result, "duplicate section")
                    result[name] = (bytes(code), [dict(offset=o, width=4, kind=k, addend=a) for o, k, a in fields],
                                    handler.batch9.relocation_symbols(raw, names[0], {}))
    return result


def metadata():
    files = [HERE / "main.rs", MAP, HARNESS / "harness/Cargo.toml", HARNESS / "harness/Cargo.lock"]
    return dict(work_item=HERE.name, component="info-api", target=TARGET, cargo=BUILD, rustc_args=RUSTC,
                sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})


def generate(node, proof):
    directory = ROOT / "work/target/info-api-query-drops"
    subprocess.run([*BUILD, "--target-dir", directory], cwd=HARNESS / "harness", check=True,
                   env=dict(os.environ, RUSTFLAGS="--cap-lints=allow"))
    good, bad = [compile_model(directory / "release/deps", flag) for flag in (False, True)]
    rows, blob = [], b""
    for method, (start, end, symbol, _) in DROPS.items():
        body, fields, names = good[symbol]
        alt, masks, symbols = bad[symbol]
        target = node.read(start, end - start)
        rows.append(dict(id=f"node115-info-api-i3921-{start:x}", method=method, start=start, end=end,
                         symbol=symbol, source_offset=len(blob), source_body_sha256=sha(body),
                         target_sha256=sha(target), relocations=fields, relocation_symbols=names,
                         destinations=[rel32(node, start + r["offset"]) for r in fields],
                         comparison=handler.compare(body, target, fields), witness=proof[method],
                         control=dict(body=alt.hex(), length=len(alt), relocations=masks, symbols=symbols,
                                      comparison=handler.compare(alt, target, masks))))
        blob += body
    return dict(**metadata(), records=rows, rustc=subprocess.check_output(RUSTC[:2] + ["--version"], text=True).strip()), blob


def check(doc, blob, node, proof):
    require(all(doc[k] == v for k, v in metadata().items()), "inputs")
    offset = 0
    for row, (method, (start, end, symbol, positions)) in zip(doc["records"], DROPS.items(), strict=True):
        require((row["method"], row["symbol"], row["start"], row["end"], row["source_offset"]) ==
                (method, symbol, start, end, offset) and node.fdes[start] == end, "symbol and extent")
        require(row["witness"] == proof[method], "query and landing pads")
        target = node.read(start, end - start)
        body = blob[offset:offset + len(target)]
        offset += len(target)
        require(sha(body) == row["source_body_sha256"] and sha(target) == row["target_sha256"], "body hashes")
        fields = [dict(offset=o, width=4, kind=9, addend=-4) for o in positions]
        require(row["relocations"] == fields and row["relocation_symbols"] == ["_rjem_sdallocx"] * len(fields),
                "GOTPCREL fields")
        require(row["destinations"] == [rel32(node, start + o) for o in positions] == [SLOT] * len(fields), "slot")
        result = handler.compare(body, target, fields)
        require(result["relocation_qualified"] and result == row["comparison"], "comparison")
        control = row["control"]
        other = bytes.fromhex(control["body"])
        require(len(other) == control["length"] == len(target) and control["relocations"] == fields and
                control["symbols"] == row["relocation_symbols"], "stride control layout")
        negative = handler.compare(other, target, fields)
        require(not negative["relocation_qualified"] and control["comparison"] == negative, "stride control")
    require(offset == len(blob), "trailing bytes")


def controls(doc, blob, node, proof):
    for method, row in enumerate(doc["records"]):
        for label, change in (
            ("missing cleanup", lambda r: r["witness"]["unwind"].pop()),
            ("changed allocator", lambda r: r["destinations"].__setitem__(0, SLOT + 8)),
            ("wrong callee", lambda r: r["relocation_symbols"].__setitem__(-1, "free")),
            ("partial extent", lambda r: r.update(end=r["end"] - 1)),
            ("swapped query", lambda r: r.update(witness=doc["records"][1-method]["witness"])),
            ("changed opcode", None),
        ):
            bad, data = copy.deepcopy(doc), blob
            part = bad["records"][method]
            if change:
                change(part)
            else:
                at = part["source_offset"]
                data = blob[:at] + bytes([blob[at] ^ 1]) + blob[at+1:]
                part["source_body_sha256"] = sha(data[at:at + part["end"] - part["start"]])
            try:
                check(bad, data, node, proof)
            except ValueError:
                print("rejected", row["method"], label)
            else:
                raise AssertionError(label)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    node = handler.Node()
    witness = witnesses(node)
    print(HERE.name, handler.SHA)
    records, binary = HERE / "records.json", HERE / "bodies.bin"
    if args.generate or args.rebuild:
        rebuilt = generate(node, witness)
        check(*rebuilt, node, witness)
        if args.generate:
            records.write_text(json.dumps(rebuilt[0], indent=2) + "\n")
            binary.write_bytes(rebuilt[1])
    doc, body = json.loads(records.read_text(), object_pairs_hook=_strict_object_pairs_268_0134), binary.read_bytes()
    check(doc, body, node, witness)
    if args.rebuild:
        require(rebuilt == (doc, body), "rebuild differs")
        print("rebuild identical", doc["rustc"])
    if args.self_test:
        controls(doc, body, node, witness)
    for row in doc["records"]:
        print(row["method"], hex(row["start"]), row["comparison"])
        print("wrong stride", row["control"]["comparison"]["non_relocation_difference_offsets"])
    print("PASS 2 FDEs, 314 bytes, 6 allocator relocations, 5 cleanup calls")


if __name__ == "__main__":
    main()
