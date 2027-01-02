"""Static #3921 snapshot request argument destructor and caller cleanup paths."""
import argparse
import copy
import importlib.util
import json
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
spec = importlib.util.spec_from_file_location("service_drop", HERE.parent / "RE-015-i3921-info-api-service-drop-115/verify.py")
service = importlib.util.module_from_spec(spec)
spec.loader.exec_module(service)
poll, require, sha = service.poll, service.require, service.sha
ROOT = service.ROOT
MODEL = HERE.parent / "RE-015-node115-info-api-s64d-future-drop"
LIB = MODEL / "harness/mylib/src/lib.rs"
MAIN = MODEL / "harness/mybin/src/main.rs"
START, END, SLOT = 0x29EC020, 0x29EC065, 0x64DF4A0
POLL, VTABLE = 0x297DFE0, 0x6443030
ARG = "_ZN4core3ptr31drop_in_place$LT$mylib..Arg$GT$"
GLUE = {"Handler..bp..": 0x29EFEE0, "Inner..q..": 0x29EE240}


def sources():
    return {**service.sources(), **{str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in (LIB, MAIN)}}


def pc(code, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", code, offset)[0]


def witnesses(node):
    frames = {f["start"]: f for f in poll.batch10.eh_frame_records(node.data)[1] if f["start"] in (START, POLL)}
    require(frames[START]["lsda"] is None and frames[POLL]["end"] == 0x297E1A8, "frames")
    slots = node.pointers()
    require((slots[VTABLE], slots[VTABLE+24]) == (GLUE["Handler..bp.."], POLL), "outer drop and poll")
    require(struct.unpack("<QQ", node.read(VTABLE + 8, 16)) == (112, 8), "outer layout")
    code = node.read(POLL, frames[POLL]["end"] - POLL)
    sites = poll.batch10.call_sites(node.read(frames[POLL]["lsda"], 256))
    require([302, 16, 419, 0] in sites and code[419:426] == bytes.fromhex("4989c64889e7e8"),
            "allocation failure drops stack argument")
    require(code[430:440] == bytes.fromhex("807b690074084889dfe8") and code[444:448] == bytes.fromhex("c6436802"),
            "conditional frame cleanup and panic state")
    calls = [POLL + off - 1 for off in (426, 440) if pc(code, POLL, off) == START]
    require(len(calls) == 2, "both cleanup calls")
    siblings = {}
    for row in json.loads((MODEL / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_268_0134)["records"]:
        start = row["start"]
        if start in GLUE.values():
            require(row["end"] == node.fdes[start], "sibling extent")
            length = row["end"] - start
            target = node.read(start, length)
            source = (MODEL / "bodies.bin").read_bytes()[row["source_offset"]:][:length]
            require(poll.compare(source, target, row["relocations"])["relocation_qualified"], "sibling code")
            siblings[hex(start)] = sha(source)
    return dict(poll=POLL, poll_sha256=sha(code), call_sites=sites, cleanup_calls=calls, vtable=VTABLE), siblings


def build(tmp, deps, units):
    allocator, = deps.glob("libtikv_jemallocator-*.rlib")
    rustc = ["rustc", "+1.95.0", "--edition", "2021", "-C", "opt-level=3", "-C", "overflow-checks=yes"]
    if units:
        rustc += ["-C", "codegen-units=16"]
    subprocess.run(rustc + ["--crate-name", "mylib", "--crate-type=rlib", "-C", "linker-plugin-lto", LIB],
                   cwd=tmp, check=True)
    subprocess.run(rustc + ["-C", "lto=thin", "-C", "save-temps", "-L", f"dependency={deps}",
                            "--extern", f"tikv_jemallocator={allocator}", "--extern", "mylib=libmylib.rlib", MAIN],
                   cwd=tmp, check=True)
    found, siblings = [], {}
    for path in tmp.glob("main.mylib*.o"):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        for names, code, fields in poll.object_functions(raw):
            symbol = names[0]
            if poll.batch9.numbered(symbol, {}) == ARG:
                found.append((bytes(code), [dict(offset=o, kind=k, addend=a, width=4) for o, k, a in fields],
                              poll.batch9.relocation_symbols(raw, symbol, {})))
            for method, start in GLUE.items():
                if "drop_in_place$LT$mylib.." + method in symbol:
                    require(hex(start) not in siblings, "unique sibling")
                    siblings[hex(start)] = sha(code)
    arg, = found
    return *arg, siblings


def generate(node, tmp, witness):
    directory = ROOT / "work/target/info-api-service-drop"
    poll.build(directory)
    deps = directory / "release/deps"
    for folder in ("explicit", "default"):
        (tmp / folder).mkdir()
    body, relocs, symbols, siblings = build(tmp / "explicit", deps, True)
    alt, fields, names, _ = build(tmp / "default", deps, False)
    target = node.read(START, END - START)
    row = dict(id=f"node115-i3929-hse2-{START:x}", start=START, end=END, source_offset=0, symbol=ARG,
               source_body_sha256=sha(body), target_sha256=sha(target), relocations=relocs,
               relocation_symbols=symbols, destinations=[pc(target, START, r["offset"]) for r in relocs],
               comparison=poll.compare(body, target, relocs), caller=witness[0], sibling_hashes=siblings,
               control=dict(body=alt.hex(), length=len(alt), relocations=fields, relocation_symbols=names))
    return dict(work_item=HERE.name, component="info-api", target=service.TARGET, sources=sources(),
                rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(), records=[row]), body


def check(doc, body, node, witness):
    require(doc["target"] == service.TARGET and doc["sources"] == sources(), "source or target digest")
    row, = doc["records"]
    require(row["symbol"] == ARG and row["start"] == START and row["end"] == node.fdes[START] == END
            and len(body) == 69 and row["source_offset"] == 0, "extent")
    target = node.read(START, END - START)
    require(sha(body) == row["source_body_sha256"] and sha(target) == row["target_sha256"], "body digest")
    require((row["caller"], row["sibling_hashes"]) == witness, "poll and future drop witnesses")
    relocs = row["relocations"]
    require(relocs == [dict(offset=o, kind=9, addend=-4, width=4) for o in (39, 63)], "fields")
    result = poll.compare(body, target, relocs)
    require(result["relocation_qualified"] and result == row["comparison"], "comparison")
    require(row["relocation_symbols"] == ["_rjem_sdallocx"] * 2 and
            [pc(target, START, r["offset"]) for r in relocs] == row["destinations"] == [SLOT, SLOT], "allocator")
    alt = row["control"]
    require(len(bytes.fromhex(alt["body"])) == alt["length"] == 48 and alt["relocation_symbols"] ==
            row["relocation_symbols"] and alt["relocations"] ==
            [dict(offset=o, kind=9, addend=-4, width=4) for o in (21, 42)], "default CGU control")


def controls(doc, body, node, witness):
    for label, change in (
        ("wrong extent", lambda r: r.update(end=END - 1)),
        ("lost frame cleanup", lambda r: r["caller"]["cleanup_calls"].pop()),
        ("wrong unwind edge", lambda r: r["caller"]["call_sites"][2].__setitem__(2, 0)),
        ("missing inner drop", lambda r: r["sibling_hashes"].pop("0x29ee240")),
        ("different tail symbol", lambda r: r["relocation_symbols"].__setitem__(1, "free")),
        ("different allocator slot", lambda r: r["destinations"].__setitem__(0, 0x64DF508)),
        ("shifted mask", lambda r: r["relocations"][0].update(offset=40)),
        ("one niche instead of two", None),
    ):
        bad, data = copy.deepcopy(doc), body
        row = bad["records"][0]
        if change:
            change(row)
        else:
            data = body[:7] + bytes([1]) + body[8:]
            row["source_body_sha256"] = sha(data)
        try:
            check(bad, data, node, witness)
        except ValueError:
            print("rejected", label)
        else:
            raise AssertionError(label)
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    node = poll.Node()
    witness = witnesses(node)
    print(HERE.name, poll.SHA)
    records, binary = HERE / "records.json", HERE / "bodies.bin"
    if args.generate or args.rebuild:
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            rebuilt = generate(node, Path(tmp), witness)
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
        print(hex(row["start"]), row["symbol"], row["comparison"])
        print("default codegen units", row["control"])
    print("PASS 1 FDE, 69 B, 61 raw-equal, 8 relocation bytes, 0 other differences")


if __name__ == "__main__":
    main()
