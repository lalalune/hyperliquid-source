"""Static #3921 comparisons of outer Info API future destructors on node 115."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import re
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
WAVE = HERE.parent / "RE-015-node115-stream-f-logic-wave2-byte-matches/harness"
LIB, MAIN = WAVE / "mylib/src/lib.rs", WAVE / "mybin/src/main.rs"
RUSTC = ["rustc", "+1.95.0", "--edition", "2021", "-C", "opt-level=3", "-C", "overflow-checks=yes"]
# Rust method, state offset, matching allocation size, number of node vtables, constructor call fields.
DROPS = {
    0x29ECF10: ("w0_u64", 41, 48, 16, [(0x297C660, 102), (0x297C770, 123), (0x297C800, 97)]),
    0x29EF5F0: ("wa_a20_p32", 61, 64, 18, [(0x297C880, 121)]),
    0x29F0250: ("wa_a40_u64", 81, 88, 1, [(0x297C910, 153)]),
    0x29F1580: ("wa_u64_r32v2", 49, 56, 3, [(0x297C6E0, 114)]),
}
CALLEES = {"_rjem_sdallocx": 0x64DF4A0, "_Unwind_Resume": 0x63F0A50}


def sources():
    return {**service.sources(), **{str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in (LIB, MAIN)}}


def pc(code, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", code, offset)[0]


def witnesses(node):
    frames = poll.batch10.eh_frame_records(node.data)[1]
    pads = {f["start"]: poll.batch10.call_sites(node.read(f["lsda"], 256)) for f in frames if f["start"] in DROPS}
    slots = node.pointers()
    tables = {}
    for start, (_, _, size, count, constructors) in DROPS.items():
        rows = [[p, *struct.unpack("<QQ", node.read(p + 8, 16)), slots[p + 24]]
                for p, v in sorted(slots.items()) if v == start]
        require(len(rows) == count and all(a == 8 and method in node.fdes for _, _, a, method in rows), "vtables")
        require(any(s == size for _, s, _, _ in rows), "allocation")
        tables[start] = rows
        for caller, field in constructors:
            code = node.read(caller, node.fdes[caller] - caller)
            require(code[field - 1] == 0xe8 and pc(code, caller, field) == start, "constructor cleanup")
    return pads, tables


def build(tmp):
    # The pinned batch 11 workspace provides the vendored allocator and its locked transitive inputs.
    directory = ROOT / "work/target/info-api-service-drop"
    poll.build(directory)
    deps = directory / "release/deps"
    allocator, = deps.glob("libtikv_jemallocator-*.rlib")
    subprocess.run(RUSTC + ["--crate-name", "mylib", "--crate-type=rlib", "-C", "linker-plugin-lto", LIB],
                   cwd=tmp, check=True)
    subprocess.run(RUSTC + ["-C", "lto=thin", "-C", "save-temps", "-L", f"dependency={deps}",
                            "--extern", f"tikv_jemallocator={allocator}", "--extern", "mylib=libmylib.rlib", MAIN],
                   cwd=tmp, check=True)
    found = {}
    for path in tmp.glob("main.mylib*.o"):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        for names, code, fields in poll.object_functions(raw):
            for start, (method, *_) in DROPS.items():
                if re.fullmatch(poll.batch9.task(r"AbciStateInfoHandler\.\." + method), names[0]):
                    require(start not in found, "unique compiler section")
                    found[start] = raw, names[0], bytes(code), fields
    return found


def layouts(image, symbol):
    data = image.read_bytes()
    lines = subprocess.check_output(["nm", image], text=True).splitlines()
    drop, = [int(line.split()[0], 16) for line in lines if line.endswith(" " + symbol)]
    sections = poll.batch9.sections(data)
    rela = next(s for s in sections if s["name"] == ".rela.dyn")
    result = set()
    for slot, kind, add in struct.iter_unpack("<QQq", data[rela["offset"]:rela["offset"] + rela["size"]]):
        if kind == 8 and add == drop:
            s = next(s for s in sections if s["address"] and s["address"] <= slot < s["address"] + s["size"])
            result.add(struct.unpack_from("<QQ", data, s["offset"] + slot + 8 - s["address"]))
    return sorted(map(list, result))


def generate(node, tmp, witness):
    functions = build(tmp)
    records, blob = [], b""
    for start, (method, state, size, count, constructors) in DROPS.items():
        raw, name, body, fields = functions[start]
        target = node.read(start, node.fdes[start] - start)
        relocs = [dict(offset=o, kind=k, addend=a, width=4) for o, k, a in fields]
        lsda = poll.batch10.Object(raw).section(".gcc_except_table." + name)[1]
        records.append(dict(id=f"node115-i3929-hse-{start:x}", start=start, end=node.fdes[start],
                            symbol=name, source_offset=len(blob),
                            source_body_sha256=sha(body), target_sha256=sha(target), relocations=relocs,
                            relocation_symbols=poll.batch9.relocation_symbols(raw, name, {}),
                            destinations=[pc(target, start, o) for o, _, _ in fields],
                            call_sites=poll.batch10.call_sites(lsda), comparison=poll.compare(body, target, relocs),
                            variants={hex(a): poll.compare(f[2], target, relocs)["non_relocation_difference_offsets"]
                                      for a, f in functions.items() if a != start},
                            linked_layouts=layouts(tmp / "main", name), node_vtables=witness[1][start],
                            constructor_calls=[a + field - 1 for a, field in constructors]))
        blob += body
    return dict(work_item=HERE.name, component="info-api", target=service.TARGET, sources=sources(),
                rustc=subprocess.check_output(RUSTC[:2] + ["--version"], text=True).strip(), records=records), blob


def check(doc, blob, node, witness):
    pads, tables = witness
    require(doc["target"] == service.TARGET and doc["sources"] == sources(), "source or target digest")
    require([r["start"] for r in doc["records"]] == list(DROPS) and len(blob) == 548, "four drops")
    for i, row in enumerate(doc["records"]):
        start = row["start"]
        method, state, size, _, constructors = DROPS[start]
        require(row["end"] == node.fdes[start] == start + 137 and row["source_offset"] == i * 137, "extent")
        require(re.fullmatch(poll.batch9.task(r"AbciStateInfoHandler\.\." + method), row["symbol"]),
                "method")
        body, target = blob[i*137:(i+1)*137], node.read(start, 137)
        require(sha(body) == row["source_body_sha256"] and sha(target) == row["target_sha256"], "body digest")
        relocs = row["relocations"]
        require(relocs == [dict(offset=o, kind=k, addend=-4, width=4) for o, k in [(74, 9), (125, 9), (133, 4)]],
                "relocation fields")
        result = poll.compare(body, target, relocs)
        require(body[7] == state and result["relocation_qualified"] and result == row["comparison"], "comparison")
        symbols = row["relocation_symbols"]
        require(symbols == ["_rjem_sdallocx", "_rjem_sdallocx", "_Unwind_Resume"], "symbols")
        require([pc(target, start, r["offset"]) for r in relocs] == row["destinations"] ==
                [CALLEES[s] for s in symbols], "callee map")
        require(row["call_sites"] == pads[start] and row["node_vtables"] == tables[start], "pads and vtables")
        require([size, 8] in row["linked_layouts"] and all(any(t[1:3] == layout for t in tables[start])
                for layout in row["linked_layouts"]), "rebuilt layout")
        require(row["constructor_calls"] == [a + field - 1 for a, field in constructors], "call sites")
        require(row["variants"] == {hex(a): [7] for a in DROPS if a != start}, "variant offsets")
        for j in range(4):
            if i != j:
                alt = poll.compare(blob[j*137:(j+1)*137], target, relocs)
                require(alt["non_relocation_difference_offsets"] == [7], "wrong layout must fail")


def controls(doc, blob, node, witness):
    for label, change in (
        ("wrong extent", lambda r: r.update(end=r["end"] - 1)),
        ("wrong method", lambda r: r.update(symbol=doc["records"][1]["symbol"])),
        ("callee alias", lambda r: r["relocation_symbols"].__setitem__(1, "_Unwind_Resume")),
        ("wrong slot", lambda r: r["destinations"].__setitem__(0, 0x64DF508)),
        ("lost landing pad", lambda r: r["call_sites"][0].__setitem__(2, 0)),
        ("shifted mask", lambda r: r["relocations"][0].update(offset=75)),
        ("missing vtable", lambda r: r["node_vtables"].pop()),
        ("wrong layout", lambda r: r.update(linked_layouts=[[56, 8]])),
        ("missing caller", lambda r: r["constructor_calls"].pop()),
    ):
        bad = copy.deepcopy(doc)
        change(bad["records"][0])
        try:
            check(bad, blob, node, witness)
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
        for method, control in row["variants"].items():
            print("variant", method, "non-relocation differences", control)
    print("PASS 4 FDEs, 548 B, 500 raw-equal, 48 relocation bytes, 0 other differences")


if __name__ == "__main__":
    main()
