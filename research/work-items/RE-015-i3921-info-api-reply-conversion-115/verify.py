"""Static #3921 final reply conversion. Only compile the Rust models."""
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
ROOT = HERE.parents[2]
HARNESS = HERE.parent / "RE-015-node115-info-api-identity-batch-10"
spec = importlib.util.spec_from_file_location("handler", HARNESS / "verify.py")
handler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(handler)
require, sha = handler.require, handler.sha
START, END = 0x2B92590, 0x2B92721
TARGET = dict(path=handler.NODE, sha256=handler.SHA)
RUSTC = ["rustc", "+1.95.0", "--edition=2024", "--crate-type=lib", "--emit=obj",
         "-Copt-level=3", "-Coverflow-checks=yes", "-Crelocation-model=pie"]
# Offset in .text, ELF relocation kind, linked destination or GOT slot, compiler symbol.
EDGES = [
    (36, 4, 0x2E4A270, "_ZN5reply5error5empty"),
    (71, 9, 0x64DF508, "memcpy"),
    (83, 9, 0x64E77E0, "raw_response"),
    (176, 4, 0x2E49700, "_ZN5reply4json"),
    (274, 4, 0x2A6C4C0, "_ZN171_$LT$http..header..map..HeaderMap$LT$T$GT$$u20$as$u20$core..iter.."
     "traits..collect..Extend$LT$$LP$core..option..Option$LT$http..header..name..HeaderName$GT$$C$T$RP$$GT$$GT$6extend"),
    (370, 4, 0x2C8DBB0, "_ZN4core3ptr129drop_in_place$LT$http..response..Response$LT$core..pin..Pin$LT$"
     "alloc..boxed..Box$LT$dyn$u20$myinner..axum..Frames$GT$$GT$$GT$$GT$"),
    (383, 4, 0x2C998B0, "_ZN4core3ptr49drop_in_place$LT$http..header..map..HeaderMap$GT$"),
    (391, 4, 0x63F0A50, "_Unwind_Resume"),
    (397, 9, 0x64DF4C0, "_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup"),
]


def pc(node, field):
    return field + 4 + struct.unpack("<i", node.read(field, 4))[0]


def witnesses(node):
    parent, = json.loads((HARNESS / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_268_0134)["records"]
    caller = node.read(handler.START, handler.END - handler.START)
    require(node.fdes[handler.START] == handler.END and sha(caller) == parent["target_sha256"], "parent FDE")
    field = 0x2E40B11
    index, = [i for i, r in enumerate(parent["relocations"]) if r["offset"] == field - handler.START]
    require(parent["relocation_symbols"][index] == "_ZN5mylib7respond" and
            node.read(field - 1, 1) == b"\xe8" and pc(node, field) == START, "parent call")
    frame, = [r for r in handler.eh_frame_records(node.data)[1] if r["start"] == START]
    require(frame["end"] == END, "FDE")
    slots = node.pointers()
    require(slots[0x64E77E0] == 0x2ED92E0 and slots[0x64DF4C0] == 0x1680CAB, "GOT pointers")
    dynamic = subprocess.check_output(["readelf", "-rW", str(ROOT / handler.NODE)], text=True)
    memcpy, = [line.split() for line in dynamic.splitlines() if line.startswith("00000000064df508 ")]
    require(memcpy[2] == "R_X86_64_GLOB_DAT" and memcpy[4] == "memcpy@GLIBC_2.14", "memcpy slot")
    # These are downstream observations only. The compared section has no data relocations.
    references = []
    for site, literal in [(0x2E4A2C4, b"null"), (0x2E4A4DA, b"application/json"),
                          (0x2E4978B, b"null"), (0x2E49D4B, b"application/json"),
                          (0x2ED92F3, b"content-type"), (0x2ED932D, b"application/json"),
                          (0x2A6CA62, b"size overflows MAX_SIZE")]:
        address = pc(node, site + 3)
        require(node.read(address, len(literal)) == literal, "callee literal")
        references.append([site, address, literal.decode()])
    return dict(caller=handler.START, call=field - 1, caller_sha256=sha(caller),
                caller_source_sha256=parent["source_body_sha256"], callee_references=references,
                raw_converter=slots[0x64E77E0], panic_cleanup=slots[0x64DF4C0],
                lsda=frame["lsda"], sites=handler.call_sites(node.read(frame["lsda"], 128)))


def dependencies(deps):
    args = ["-L", f"dependency={deps}"]
    for name in ("myinner", "http", "serde_json"):
        lib, = deps.glob(f"lib{name}-*.rlib")
        args += ["--extern", f"{name}={lib}"]
    return args


def test_model(deps):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        binary = Path(tmp) / "reply-tests"
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Clto=thin",
                        "-Coverflow-checks=yes", "-Ccodegen-units=16", "--test", *dependencies(deps),
                        HERE / "reply.rs", "-o", binary], check=True)
        subprocess.run([binary, "--test-threads=1"], check=True)


def compile_reply(deps, units, wrong=False):
    args = [*RUSTC, f"-Ccodegen-units={units}", *dependencies(deps)]
    if wrong:
        args += ["--cfg", "wrong_converter"]
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        subprocess.run([*args, HERE / "reply.rs"], cwd=tmp, check=True)
        found = []
        for obj in Path(tmp).glob("*.o"):
            raw = obj.read_bytes()
            for names, code, fields in handler.object_functions(raw):
                if handler.batch9.numbered(names[0], {}) == "_ZN5reply7respond":
                    symbols = handler.batch9.relocation_symbols(raw, names[0], {})
                    sites = handler.call_sites(handler.Object(raw).section(".gcc_except_table." + names[0])[1])
                    found.append((bytes(code), dict(relocations=[dict(offset=o, width=4, kind=k, addend=a)
                                                                for o, k, a in fields],
                                                    relocation_symbols=symbols, sites=sites)))
        result, = found
        return result


def generate(node, witness):
    directory = ROOT / "work/target/info-api-reply"
    raw, symbol, parent, fields = handler.build(directory)
    require(sha(parent) == witness["caller_source_sha256"] and
            handler.batch9.relocation_symbols(raw, symbol, {})[fields.index((7681, 4, -4))] == "_ZN5mylib7respond",
            "rebuilt handler call")
    deps = directory / "release/deps"
    body, meta = compile_reply(deps, 16)
    twin, wrong = compile_reply(deps, 16, True)
    single, _ = compile_reply(deps, 1)
    target = node.read(START, END - START)
    row = dict(id="node115-info-api-i3921-2b92590", start=START, end=END, source_offset=0,
               source_body_sha256=sha(body), target_sha256=sha(target), **meta,
               destinations=[pc(node, START + r["offset"]) for r in meta["relocations"]],
               comparison=handler.compare(body, target, meta["relocations"]))
    return dict(work_item=HERE.name, component="info-api", target=TARGET, sources=sources(), witness=witness,
                rustc=subprocess.check_output(RUSTC[:2] + ["--version"], text=True).strip(),
                build=RUSTC, records=[row], wrong_converter=dict(sha256=sha(twin), **wrong),
                single_unit=dict(length=len(single), sha256=sha(single))), body


def sources():
    files = [HERE / "reply.rs", HARNESS / "records.json", HARNESS / "verify.py"]
    return {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files}


def check(doc, body, node, witness):
    require(doc["target"] == TARGET and doc["sources"] == sources() and doc["build"] == RUSTC, "inputs")
    row, = doc["records"]
    require((row["start"], row["end"], row["source_offset"]) == (START, END, 0) and
            node.fdes[START] == END and len(body) == END - START, "extent")
    target = node.read(START, END - START)
    require(sha(target) == row["target_sha256"] and sha(body) == row["source_body_sha256"], "raw hashes")
    require(doc["witness"] == witness and row["sites"] == witness["sites"], "caller and landing pads")
    require(row["relocations"] == [dict(offset=o, width=4, kind=k, addend=-4) for o, k, _, _ in EDGES], "fields")
    expected = [s for _, _, _, s in EDGES]
    destinations = [pc(node, START + o) for o, _, _, _ in EDGES]
    require(row["relocation_symbols"] == expected and row["destinations"] == destinations ==
            [a for _, _, a, _ in EDGES] and len(set(expected)) == len(set(destinations)) == 9, "call mapping")
    result = handler.compare(body, target, row["relocations"])
    require(result["relocation_qualified"] and result == row["comparison"], "instruction mismatch")
    twin = doc["wrong_converter"]
    require(twin["sha256"] == sha(body) and twin["sites"] == row["sites"] and
            twin["relocations"] == row["relocations"] and twin["relocation_symbols"] ==
            expected[:2] + ["text_response"] + expected[3:], "wrong-callee twin")
    require(0 < doc["single_unit"]["length"] != len(body), "single unit control")


def controls(doc, body, node, witness):
    for label, change in (
        ("wrong converter, identical object bytes", lambda r: r.update(relocation_symbols=doc["wrong_converter"]["relocation_symbols"])),
        ("merged cleanup calls", lambda r: r["destinations"].__setitem__(6, 0x2C8DBB0)),
        ("incorrect mask", lambda r: r["relocations"][0].update(offset=37)),
        ("truncated FDE", lambda r: r.update(end=END - 1)),
        ("lost unwind path", lambda r: r["sites"].pop(1)),
        ("changed reply tag", None),
    ):
        bad, data = copy.deepcopy(doc), body
        row = bad["records"][0]
        if change:
            change(row)
        else:
            data = body[:20] + b"\x04" + body[21:]
            row["source_body_sha256"] = sha(data)
        try:
            check(bad, data, node, witness)
        except ValueError as exc:
            print("rejected", label, "-", exc)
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
        if args.rebuild:
            test_model(ROOT / "work/target/info-api-reply/release/deps")
    row, = doc["records"]
    print(hex(START), row["comparison"])
    print("single unit", doc["single_unit"])
    print("destinations", list(map(hex, row["destinations"])))
    print("PASS 1 FDE, 401 bytes, 9 relocations, 5 call sites")


if __name__ == "__main__":
    main()
