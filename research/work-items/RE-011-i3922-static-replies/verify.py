"""RE-011 #3922. Rebuild the two constant synchronous replies on node #115."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = HERE.parent / "RE-011-i3922-receipt-cancellation/verify.py"
spec = importlib.util.spec_from_file_location("receipt", PREV)
rpc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rpc)
require, digest, deps = rpc.require, rpc.digest, rpc.DEPS
SPECS = [
    ("eth_syncing", "syncing28", 0x2d00f80, 0x22d4840),
    ("eth_maxPriorityFeePerGas", "priority28", 0x2d01090, 0x22d02d0),
]
FIXED = {"_rjem_sdallocx": 0x64df4a0, "_Unwind_Resume": 0x63f0a50,
         "panic_in_cleanup": 0x64df4c0, "drop_in_place$LT$rpc..Extensions": 0x2df9330,
         "hashbrown..raw..RawTable": 0x2f19d90}


def build(variant=False):
    cache = ROOT / "work/regdeps"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--lib", "--offline", "--locked",
                    "--manifest-path", deps / "Cargo.toml", "--target-dir", cache, "-j4"], check=True)
    lib = cache / "release/deps"
    alloc, = lib.glob("libtikv_jemallocator-*.rlib")
    flags = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
             "-C", "codegen-units=16", "-L", f"dependency={lib}", "-L", ".",
             "--extern", f"support={cache}/release/libsupport.rlib"]
    if variant:
        flags.extend(["--cfg", "changed_reply"])
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp)
        for src in ("harness.rs", "rpc.rs"):
            (path / src).write_bytes((HERE / src).read_bytes())
        (path / "main.rs").write_text(rpc.batch6.MAIN)
        for cmd in (["--crate-type=rlib", "--crate-name=rpc", "rpc.rs"],
                    ["--extern", "rpc=librpc.rlib", "--crate-type=rlib", "--crate-name=model", "harness.rs"],
                    ["--extern", f"tikv_jemallocator={alloc}", "--extern", "model=libmodel.rlib",
                     "--crate-name=app", "-C", "lto=thin", "-C", "save-temps", "main.rs", "-o", "app"]):
            subprocess.run([*flags, *cmd], cwd=path, check=True)
        functions = {}
        for file in sorted(path.glob("app.model*.rcgu.o")):
            data = file.read_bytes()
            elf = rpc.ELFFile(io.BytesIO(data))
            for names, code, _ in rpc.batch6.object_functions(data):
                name = names[0]
                if not any(key in name for key in ("syncing28", "priority28", "FnOnce40call_once")):
                    continue
                section = elf.get_section_by_name(".gcc_except_table." + name)
                functions[name] = code, rpc.references(data, name), section.data()
        return functions


def compare(start, code, body, refs, destinations, forward, reverse):
    require(len(code) == len(body), "extent mismatch")
    rels = []
    for off, kind, add, sym in refs:
        require(add == -4 and kind in (4, 9) and code[off:off+4] == bytes(4), "object field")
        dest = start + off - add + struct.unpack_from("<i", body, off)[0]
        require([v for k, v in destinations.items() if k in sym] == [dest], "wrong callee")
        require(forward.setdefault(sym, dest) == dest and reverse.setdefault(dest, sym) == sym,
                "non-bijective reference")
        rels.append(dict(offset=off, width=4, type=kind, addend=add, symbol=sym, target=hex(dest)))
    require({int(r["target"], 16) for r in rels} == set(destinations.values()), "missing callee")
    return rels, rpc.batch6.measure(code, body, rels)


def check_encoders(read, fdes):
    """Check selected downstream instructions separately from the two Rust matches."""
    def relative(owner, at, opcode, dest):
        end = at + len(opcode) + 4
        require(owner <= at and end <= fdes[owner]["end"], "edge outside FDE")
        delta = struct.unpack("<i", read(end-4, 4))[0]
        require(read(at, len(opcode)) == opcode and end + delta == dest, "encoder edge")

    def anchor(at, instructions):
        expected = bytes.fromhex(instructions)
        require(read(at, len(expected)) == expected, f"encoder instructions at {at:#x}")

    relative(0x22d4840, 0x22d49ce, b"\xe8", 0x260a990)
    relative(0x22d02d0, 0x22d045e, b"\xe8", 0x260a260)
    # Both serializers branch on the owned flag. The value follows it by one or eight bytes.
    for site in (0x260aaf4, 0x260a3ca):
        anchor(site, "41 80 7e 08 00 75 3b")
    anchor(0x260ab36, "49 83 c6 09 41 0f b6 06 48 89 c2 48 83 f2 05")
    relative(0x260a990, 0x260ab45, b"\x48\x8d\x0d", 0x459fd8)
    relative(0x260a990, 0x260ab4c, b"\x48\x8d\x35", 0x5f144d)
    anchor(0x260ab53, "48 85 c0 48 0f 45 f1")
    anchor(0x260a40c, "49 83 c6 10")
    relative(0x260a260, 0x260a421, b"\x48\x8d\x05", 0x29fcd50)
    # Upper limbs zero selects the low-word do-while loop. Zero still emits one digit.
    anchor(0x29fcd57, "48 8b 57 10 4c 8b 47 18 48 8b 47 08 48 09 d0 4c 09 c0")
    relative(0x29fcd50, 0x29fcd69, b"\x0f\x84", 0x29fce4c)
    anchor(0x29fce4c, "48 8b 07 45 31 c9")
    relative(0x29fcd50, 0x29fce52, b"\x48\x8d\x0d", 0x455d40)
    anchor(0x29fce60, "89 c2 83 e2 0f 48 c1 e8 04 0f b6 14 0a 42 88 54 0c 0f 49 ff c9 48 85 c0 75 e6")
    relative(0x29fcd50, 0x29fcebe, b"\x48\x8d\x15", 0x4790cd)
    for va, text in [(0x459fd8, b"true"), (0x5f144d, b"false"),
                     (0x455d40, b"0123456789abcdef"), (0x4790cd, b"0x")]:
        require(read(va, len(text), ".rodata") == text, "encoder literal")
    print("Downstream boolean selection and zero quantity hex path verified (no window credit).")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true", help="rebuild (also the default)")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    print(HERE.name, rpc.SHA, version)
    funcs, variants = build(), build(True)
    read, fdes, ptr, _ = rpc.target()
    check_encoders(read, fdes)
    routes = {r["method"]: r for r in json.loads(rpc.ROUTES.read_bytes())["routes"]}
    records, bodies, forward, reverse = [], bytearray(), {}, {}
    for method, key, start, encoder in SPECS:
        route = routes[method]
        desc = int(route["descriptor"], 16)
        once = ptr[desc+24]
        require(route["tag"] == 0 and ptr[desc+32] == ptr[desc+40] == start
                and once == int(route["once"], 16), "dispatch")
        name, = [n for n in funcs if key in n]
        code, refs, lsda = funcs[name]
        end = fdes[start]["end"]
        body = read(start, end-start)
        dest = {**FIXED, "MethodResponse8response": encoder}
        rels, result = compare(start, code, body, refs, dest, forward, reverse)
        require(len(rels) == 9 and lsda == read(fdes[start]["lsda"], len(lsda),
                                               ".gcc_except_table"), "LSDA or reference count")
        # A same-size FnOnce twin has identical instructions but calls the other callback.
        shim, = [n for n, (_, edges, _) in funcs.items() if any(s == name for *_, s in edges)]
        scode, edges, _ = funcs[shim]
        shim_dest = {name: start, "drop_slow": 0x64e6eb8, "_Unwind_Resume": 0x63f0a50,
                     "panic_in_cleanup": 0x64df4c0}
        srefs, _ = compare(once, scode, read(once, fdes[once]["end"]-once), edges,
                           shim_dest, forward, reverse)
        print(method, hex(start), len(code), "raw", result["raw_equal_bytes"],
              "LSDA", len(lsda), "consuming slot", hex(once), "encoder", hex(encoder))
        alt, = [v for n, v in variants.items() if key in n]
        print("changed reply length", len(alt[0]), digest(alt[0]))
        for label, candidate, masks, mapping in [
            ("changed reply", alt[0], alt[1], dest), ("short", code[:-1], refs, dest),
            ("opcode", bytes([code[0]^1])+code[1:], refs, dest),
            ("missing", code, refs[:1]+refs[2:], dest),
            ("wrong encoder", code, refs, {**FIXED, "MethodResponse8response": SPECS[1-len(records)][3]})]:
            try:
                compare(start, candidate, body, masks, mapping, {}, {})
            except (ValueError, struct.error) as error:
                print(label, "rejected", error)
            else:
                raise ValueError(f"{label} accepted")
        records.append(dict(method=method, symbol=name, start=start, end=end, fde=fdes[start],
                            descriptor=desc, consuming_slot=once, consuming_edges=srefs,
                            lsda_hex=lsda.hex(), call_sites=rpc.call_sites(lsda, 0), relocations=rels,
                            source_offset=len(bodies), source_body_sha256=digest(code),
                            target_body_sha256=digest(body), comparison=result))
        bodies.extend(code)
    totals = rpc.batch6.summarize([r["comparison"] for r in records])
    print(totals)
    inputs = [HERE / "harness.rs", HERE / "rpc.rs", PREV, rpc.ROUTES, rpc.PREFIX / "verify.py",
              Path(rpc.batch6.__file__), deps / "support.rs", deps / "Cargo.toml", deps / "Cargo.lock"]
    doc = dict(packet=HERE.name, component="evm-rpc", issue=3922, target_sha256=rpc.SHA,
               compiler=version, inputs={str(p.relative_to(ROOT)): digest(p.read_bytes())
                                         for p in inputs}, totals=totals, records=records)
    for file, value in [("records.json", (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()),
                        ("bodies.bin", bodies)]:
        if args.write:
            (HERE / file).write_bytes(value)
        else:
            require((HERE / file).read_bytes() == value, f"rebuild drift: {file}")


if __name__ == "__main__":
    main()
