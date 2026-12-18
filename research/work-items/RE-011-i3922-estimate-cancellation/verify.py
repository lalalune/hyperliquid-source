"""RE-011 #3922. Rebuild the eth_estimateGas cancellation paths."""
import argparse
import importlib.util
import io
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
PREV = HERE.parent / "RE-011-i3922-chain-id/verify.py"
spec = importlib.util.spec_from_file_location("chain", PREV)
chain = importlib.util.module_from_spec(spec)
spec.loader.exec_module(chain)
rpc, require = chain.rpc, chain.require
MAP = "drop_in_place$LT$core..option..Option$LT$std..collections..hash..map..HashMap"
INPUTS = "drop_in_place$LT$model..Inputs"
HANDLER = "drop_in_place$LT$model..Server..estimate.."


def build(smaller=False, cold=0):
    cache = chain.ROOT / "work/regdeps"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--lib", "--offline", "--locked",
                    "--manifest-path", chain.deps / "Cargo.toml", "--target-dir", cache, "-j4"],
                   check=True)
    lib = cache / "release/deps"
    alloc, = lib.glob("libtikv_jemallocator-*.rlib")
    flags = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
             "-C", "codegen-units=16", "-L", f"dependency={lib}", "-L", "."]
    if cold is not None:
        flags.extend(["-C", f"llvm-args=-inline-cold-callsite-threshold={cold}"])
    if smaller:
        flags.extend(["--cfg", "smaller"])
    with tempfile.TemporaryDirectory(dir=chain.ROOT / "work") as tmp:
        path = Path(tmp)
        (path / "main.rs").write_text(rpc.batch6.MAIN)
        (path / "harness.rs").write_bytes((HERE / "harness.rs").read_bytes())
        subprocess.run([*flags, "--crate-type=rlib", "--crate-name=model", "harness.rs"],
                       cwd=path, check=True)
        subprocess.run([*flags, "--extern", f"tikv_jemallocator={alloc}", "--extern",
                        "model=libmodel.rlib", "--crate-name=app", "-C", "lto=thin", "-C",
                        "save-temps", "main.rs", "-o", "app"], cwd=path, check=True)
        result = {}
        for file in sorted(path.glob("app.model*.rcgu.o")):
            data = file.read_bytes()
            elf = rpc.ELFFile(io.BytesIO(data))
            for names, code, _ in rpc.batch6.object_functions(data):
                name = names[0]
                for key in (MAP, HANDLER, INPUTS):
                    if key in name:
                        require(key not in result, "duplicate body")
                        section = elf.get_section_by_name(".gcc_except_table." + name)
                        result[key] = (name, (code, rpc.references(data, name),
                                              section.data() if section else b""))
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true", help="also the default")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    funcs = build()
    name, built = funcs[HANDLER]
    read, fdes, ptr, routes = rpc.target()
    method = "eth_estimateGas"
    route = rpc.trace(read, fdes, ptr, routes[method], 0x2d06804)
    start = route["drop"]
    require((start, route["handler"], route["size"], route["align"]) ==
            (0x29eadd0, 0x2a225c0, 2208, 16), "handler table mismatch")
    for va, code in [(0x2d0678f, "bae0010000"), (0x2d067d3, "bfa0080000"),
                     (0x2d067f2, "baa0080000"), (0x2d0681e, "ff5018")]:
        expected = bytes.fromhex(code)
        require(read(va, len(expected)) == expected, "allocation, copy or poll")
    shared = {"model..Account$LT$T": 0x29ef890, "_rjem_sdallocx": 0x64df4a0}
    dest = {**shared, "model..Tx": 0x29f27a0, "model..Run": 0x29effc0,
            MAP: 0x29e9670, "_Unwind_Resume": 0x63f0a50, "panic_in_cleanup": 0x64df4c0}
    forward, reverse = {}, {}
    record = chain.verify_body(read, fdes, start, built, dest, forward, reverse)
    require(len(record["relocations"]) == 7, "missing reference")
    record.update(method=method, symbol=name, source_offset=0, route=route)
    print(method, hex(start), "LSDA", len(built[2]), route)
    symbol, (code, edges, lsda) = funcs[MAP]
    require(not lsda, "map exception data")
    require(symbol == reverse[dest[MAP]], "unwind target")
    va = dest[MAP]
    body = read(va, fdes[va]["end"] - va)
    rels, comparison = chain.replies.compare(va, code, body, edges, shared, forward, reverse)
    record["map_witness"] = dict(start=va, fde=fdes[va], relocations=rels, comparison=comparison,
                                  source_body_sha256=chain.digest(code), target_body_sha256=chain.digest(body))
    # The child forwards its initial state and its saved arguments to
    # the same input cleanup. Require both edges before comparing it.
    child, inputs = dest["model..Run"], 0x29ebee0
    require(read(child+7, 7) == bytes.fromhex("0fb68740020000"), "child state")
    for site, opcode in [(0x29f0028, 0xe9), (0x29f005f, 0xe8)]:
        op, delta = struct.unpack("<Bi", read(site, 5))
        require(child <= site < fdes[child]["end"] - 4 and op == opcode
                and site+5+delta == inputs, "input drop edge")
    iname, ibuilt = funcs[INPUTS]
    idest = {key: value for key, value in dest.items() if key != "model..Run"}
    witness = chain.verify_body(read, fdes, inputs, ibuilt, idest, forward, reverse)
    witness.update(symbol=iname, caller=child, sites=[0x29f0028, 0x29f005f])
    record["inputs_witness"] = witness
    print("input and map witnesses", hex(inputs), len(ibuilt[0]), hex(va), len(code))
    variants = build(smaller=True)
    alt = variants[HANDLER][1]
    chain.controls(read, fdes, start, built, dest, alt, {**dest, "model..Run": 0x29f1450})
    default = build(cold=None)[HANDLER][1][0]
    print("default cold threshold", len(default), chain.digest(default))
    require(len(default) != len(built[0]), "unexpected default match")
    chain.save(HERE, {"model": [HERE / "harness.rs"]}, [record], built[0], args.write,
               [Path(__file__).resolve()])


if __name__ == "__main__":
    main()
