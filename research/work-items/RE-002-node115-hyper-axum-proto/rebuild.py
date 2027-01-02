"""RE-002 #11389. Hold out the Axum / Hyper ProtoServer cleanup on Linux node #115."""
import argparse
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import runpy
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
W6 = HERE.parent / "RE-001-node115-wave20-unattributed-a-census/harness/w6_h2_hyper_tokio_exact"
HSE = HERE.parent / "RE-002-i3929-harness-same-extent-census"
H2 = HERE.parent / "RE-002-node115-hyper-client-objects"
q = SimpleNamespace(**runpy.run_path(str(HERE.parent / "RE-002-node115-tokio-worker-drops/rebuild.py")))
p, check, digest = q.p, q.check, q.digest
VA, LENGTH = 0x2AADFC0, 489
LABEL = "hyper..server..conn..ProtoServer"
PINS = {
    W6 / "Cargo.lock": "33d2a698b1540f51e6d9fa13c6526d966629de4c27840b82c85e31da162eba57",
    W6 / "Cargo.toml": "c19c724b538c68aa3f3a699ac9248d3e8b7676662d9b53fef55dc69e11f1b6aa",
    H2 / "census.json": "148ea788afb565ab337fdc98cf59e3cbae1ca0eb4ef483787d3afd4310a6604b",
    H2 / "bodies.bin": "5ac54091bd6d5a70bd4204491058f5e9e9f45a5ab2b046073e56a9ca945f89aa",
}


def compile_fresh(deps, root):
    libs = []
    for name in ("axum", "hyper", "tikv_jemallocator"):
        lib, = sorted(deps.glob("lib" + name + "-*.rlib"))
        libs += ["--extern", f"{name}={lib}"]
    controls = {}
    tower, = sorted(deps.glob("libtower-*.rlib"))
    subprocess.run(["rustc", "+1.95.0", "--crate-name", "proto", "--crate-type=lib", "--edition=2021",
                    "-Copt-level=3", "-Coverflow-checks=yes", "--emit=obj", "--out-dir", root,
                    "-Ccodegen-units=1", "-Ldependency=" + str(deps), *libs, "--extern", f"tower={tower}",
                    HERE / "direct.rs"], check=True)
    direct = q.extract(root / "proto.o")
    check(not any(LABEL in s for s in direct), "direct library control")
    controls["direct"] = {s: len(u[0]) for s, u in direct.items() if s.startswith("_ZN5proto")}
    print("Direct library has no separate ProtoServer drop", controls["direct"])
    for source, n in (("unrooted.rs", 16), ("main.rs", 16), ("main.rs", 8), ("main.rs", 4)):
        tag = source + "-" + str(n)
        out = root / tag
        out.mkdir()
        subprocess.run(["rustc", "+1.95.0", "--crate-name", "proto", "--crate-type=bin",
                        "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "--emit=obj",
                        "-Clto=thin", "--out-dir", out, f"-Ccodegen-units={n}", "-Ldependency=" + str(deps),
                        *libs, HERE / source], check=True)
        units = defaultdict(list)
        for obj in sorted(out.glob("proto.proto.*.rcgu.o")):
            for sym, unit in q.extract(obj).items():
                if unit not in units[sym]:
                    units[sym].append(unit)
        key, = [s for s in units if LABEL in s and "drop_in_place" in s]
        check("AddExtension" in key and "ConnectInfo" in key and "SocketAddr" in key, "service")
        variants = sorted(units[key], key=lambda unit: len(unit[0]))
        controls[tag] = [dict(length=len(data), raw_sha256=digest(data), fields=len(fs)) for data, fs in variants]
        sizes = [len(data) for data, _ in variants]
        print(source, n, "CGUs, ProtoServer sections", sizes)
        expected = [471, 649] if source == "unrooted.rs" else {16: [471, 631], 8: [482, 798], 4: [489]}[n]
        check(sizes == expected, "ThinLTO partition controls")
    return units, key, controls


def predict(image, starts, units, key):
    elf = ELFFile(BytesIO(image))
    text = elf.get_section_by_name(".text")
    bias = text["sh_addr"] - text["sh_offset"]
    check(not any(image[VA-bias:VA-bias+LENGTH]), "subject should be redacted")
    by_size = defaultdict(list)
    for va, end in starts.items():
        if va != VA:
            by_size[end-va].append(va)
    unit, = units[key]
    symbols = {s for _, s in unit[1]}
    deps, evidence = {}, []

    def code(va):
        check(va != VA, "held out")
        return image[va-bias:starts[va]-bias]

    def field(va, off):
        return va + off + 4 + q.bytes_at(code(va), off)

    def matches(candidate):
        data, fields = candidate
        return sorted(a for a in by_size[len(data)] if
                      p.compare(data, code(a), [f for f, _ in fields])["relocation_qualified"])

    def bind(sym, value, why):
        check(deps.setdefault(sym, value) == value, "conflict: " + sym)
        evidence.append(dict(symbol=sym, value=hex(value), witness=why))

    def role(pattern):
        name, = [s for s in symbols if pattern in s]
        return name

    def witness(sym, n):
        variants = [u for u in units[sym] if len(u[0]) == n]
        hits = [(addr, u) for u in variants for addr in matches(u)]
        (va, u), = hits
        if sym in symbols:
            bind(sym, va, ["unique compiler section", n, digest(u[0])])
        for f, callee in u[1]:
            off = f["offset"]
            if callee in symbols or callee == key:
                check(f["kind"] in (2, 4, 9) and f["addend"] == -4, "independent operand")
                bind(callee, field(va, off), [hex(va), off, sym])
        return va

    # NewSvcTask fixes the subject address before we read its code. Server and
    # Fallback also independently fix the same Arc GOT reference.
    for pattern, n in (("new_svc..NewSvcTask", 299), ("hyper..server..server..Server", 141),
                       ("hyper..server..conn..Fallback", 31)):
        name, = [s for s in units if pattern in s and any(len(u[0]) == n for u in units[s])]
        witness(name, n)
    check(deps[key] == VA, "incoming task edge")
    conn = witness(role("h1..conn..Conn"), 269)
    h1 = witness(role("h1..dispatch..Server"), 99)
    pin = witness(role("core..pin..Pin"), 179)
    check(conn != h1, "distinct H1 operations")
    # Distinguish the four Sender copies by the dispatcher which drops the
    # matching service and pinned outgoing body in its unwind path.
    sender = role("hyper..body..body..Sender")
    candidates = sorted({a for u in units[sender] if len(u[0]) == 296 for a in matches(u)})
    check(len(candidates) == 4, "all Sender alternatives")
    choices = []
    for a in by_size[498]:
        if all(code(a)[i-1] == 0xe8 for i in (212, 406, 441, 462, 474)) and (
                field(a, 406) == pin == field(a, 474) and field(a, 441) == h1 and
                field(a, 212) == field(a, 462) in candidates):
            choices.append(a)
    dispatcher, = choices
    bind(sender, field(dispatcher, 212), [hex(dispatcher), 212, 462, hex(h1), hex(pin)])
    # The existing srv10 artifact identifies a unique H2 State body. Its own
    # unresolved calls do not participate in predicting this incoming link.
    h2 = role("h2..server..State")
    archived, = [r for r in json.loads((H2 / "census.json").read_bytes())["records"]
                 if r["symbol"].split("17h")[0] == h2.split("17h")[0]
                 and r["build"] == "srv10" and r["end"] - r["start"] == 561]
    o = archived["source_offset"]
    data = (H2 / "bodies.bin").read_bytes()[o:o+561]
    check(digest(data) == archived["source_body_sha256"], "srv10 H2 output")
    state, = matches((data, [(f, "") for f in archived["relocations"]]))
    bind(h2, state, ["unique srv10 H2 candidate", digest(data)])
    # Cross-check all four class-specific service links in the same external
    # call frame that also drops the subject four times.
    edges = {555: deps[sender], 5851: state, 11634: VA, 11953: deps[role("RouteFuture")],
             13815: deps[role("RouteFuture")], 13839: deps[role("drop_in_place$LT$axum..extension..AddExtension")],
             14165: VA, 15283: deps[role("drop_in_place$LT$axum..extension..AddExtension")], 16285: VA, 16353: deps[sender],
             16653: h1, 16734: VA}
    anchor, = [a for a in by_size[17196] if all(code(a)[i-1] == 0xe8 and field(a, i) == val
                                                for i, val in edges.items())]
    check(set(deps) == symbols | {key}, "all references")
    result = q.place(unit, VA, deps)
    for i in range(len(unit[1])):
        check(result != q.place(unit, VA, deps, i), "shifted operand")
    for alt in set(candidates) - {deps[sender]}:
        check(result != q.place(unit, VA, {**deps, sender: alt}), "different Sender")
    return result, dict(inputs=evidence, senders=list(map(hex, candidates)), common_caller=hex(anchor),
                        common_edges={i: hex(v) for i, v in edges.items()})


def rebuild(units, key, controls):
    image = (p.ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(digest(image) == p.TARGET, "target")
    _, frames, _ = p.fde_extents(image)
    starts = {f["start"]: f["end"] for f in frames if f["section"] == ".text"}
    check(starts[VA] == VA + LENGTH, "complete target FDE")
    text = ELFFile(BytesIO(image)).get_section_by_name(".text")
    off = VA - text["sh_addr"] + text["sh_offset"]
    masked = bytearray(image)
    masked[off:off+LENGTH] = bytes(LENGTH)
    placed, proof = predict(bytes(masked), starts, units, key)
    del masked
    native = image[off:off+LENGTH]
    prior, = [r for r in json.loads((HSE / "census.json").read_bytes())["records"] if r["start"] == VA]
    pos = prior["source_offset"]
    old = (HSE / "bodies.bin").read_bytes()[pos:pos+LENGTH]
    check(digest(old) == "2005f469a0a3249b33e90eb496d898c96f674b9ca1da95f2a57450d39839840f", "prior compiler")
    before = p.compare(old, native, prior["relocations"])
    check(len(before["non_relocation_difference_offsets"]) == 11, "plain Router control")
    unit, = units[key]
    raw, fields = unit[0], q.all_fields(unit)
    direct = p.compare(raw, native, fields)
    check(direct["relocation_qualified"] and len(fields) == 24 and placed == native, "linked equality")
    p.verify_mutations(raw, native, fields)
    p.verify_mutations(placed, native, [])
    record = dict(id="node115-i3929-hse-2aadfc0", start=VA, end=VA+LENGTH, source_offset=0,
                  source_body_sha256=digest(raw), source_symbol=key, target_body_sha256=digest(native),
                  placed_sha256=digest(placed), prior=before, raw=direct, placed=p.compare(placed, native, []),
                  relocations=fields, references=[s for f, s in unit[1]])
    print(hex(VA), "prior", before["raw_equal_bytes"], "compiler", direct["raw_equal_bytes"], "of", LENGTH)
    print("393/393 literals, 24/24 resolved fields, 489/489 linked, zero masks")
    print("Rejected 393 literal flips, 24 omissions, 24 shifts, 3 alternate Senders and 489 placed flips")
    return raw, placed, dict(target_sha256=p.TARGET, controls=controls, witnesses=proof, records=[record])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("deps", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for path, wanted in PINS.items():
        check(digest(path.read_bytes()) == wanted, "source input " + path.name)
    with TemporaryDirectory() as tmp:
        units, key, controls = compile_fresh(args.deps.resolve(), Path(tmp))
    raw, placed, report = rebuild(units, key, controls)
    for name, data in (("bodies.bin", raw), ("placed.bin", placed),
                       ("records.json", json.dumps(report, indent=2, sort_keys=True).encode() + b"\n")):
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        check(path.read_bytes() == data, name + " drift")
        print(digest(data), name)


if __name__ == "__main__":
    main()
