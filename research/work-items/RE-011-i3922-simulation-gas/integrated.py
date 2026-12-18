"""RE-011 #3922. Repeat the gas comparison with the published REVM types. MIT."""
from pathlib import Path
import subprocess
import tempfile

from rebuild import BASIC, GAS, HERE, BIN, digest, measure, name, readers, require, unwind

WAVE = Path("research/work-items/RE-002-node115-thinlto-wave3-census/w3_revm41")
TARGET = Path("work/i3922-gas-wave41")


def compile_probe(folder):
    deps = TARGET/"release/deps"
    args = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes",
            "-Ccodegen-units=16", "-L", f"dependency={deps}", "--out-dir", folder,
            "--emit=obj", "--crate-type=rlib", "-Cllvm-args=-inline-threshold=450",
            "-Cllvm-args=-import-instr-limit=2000", "--crate-name", "db"]
    for dep in ("revm_database", "tikv_jemallocator"):
        lib, = deps.glob(f"lib{dep}-*.rlib")
        args.extend(["--extern", f"{dep}={lib}"])
    subprocess.run([*args, HERE/"integrated.rs"], check=True)
    funcs = {}
    for f in sorted(Path(folder).glob("db.db.*.o")):
        obj = unwind.Object(f.read_bytes())
        for func in obj.functions():
            symbol = name(func[0][0])
            if symbol in ("db::gas", "<revm_database::in_memory_db::CacheDB<ExtDB> as "
                          "revm_database_interface::Database>::basic"):
                require(symbol not in funcs, "duplicate symbol")
                funcs[symbol] = (obj, *func)
    gas = funcs.pop("db::gas")
    lookup, = funcs.values()
    return gas, lookup


def replay(image, target):
    with tempfile.TemporaryDirectory(dir="work") as folder:
        gas, lookup = compile_probe(folder)
    row, body, _ = measure(gas, GAS, image, target)
    require(body == BIN.read_bytes(), "different caller")
    obj, _, sec, pos, _ = gas
    names = []
    for field in row["relocations"]:
        kind, index, addend = obj.relocations(sec)[pos+field["offset"]]
        symbol = obj.text(obj.syms[index][0])
        require(addend == -4, "unexpected addend")
        if field["offset"] == 53:
            require(kind == 4 and symbol == lookup[1][0], "CacheDB::basic cross-object call")
        names.append(name(symbol))
    require(names[1:] == ["alloc::sync::Arc<T,A>::drop_slow",
                          "ruint::div::<impl ruint::Uint<_,_>>::div_rem_by_ref"], "helper names")
    obj, _, sec, pos, size = lookup
    candidate = obj.section(sec)[pos:pos+size]
    length = image.fdes[BASIC]-BASIC
    require(len(candidate) == size != length, "revisit lookup")
    return (digest(body), row["raw_equal_bytes"], names, size, digest(candidate),
            length, digest(image.read(BASIC, length, ".text")))


if __name__ == "__main__":
    require(digest((WAVE/"Cargo.lock").read_bytes()) ==
            "ff6f323a6e2bf2663985c0fdba04a9c8a82c5dc5c2515078928d9ac0c51034a1", "lock")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j4",
                    "--manifest-path", WAVE/"Cargo.toml", "--target-dir", TARGET,
                    "-p", "revm-database", "-p", "tikv-jemallocator"], check=True)
    image, target = readers.Image(), unwind.load_target()
    result = replay(image, target)
    require(result == replay(image, target), "witness drift")
    body, raw, names, size, source, extent, expected = result
    print("RE-011 #3922 node #115", readers.SHA)
    print("REVM 41 caller twice", hex(GAS), raw, body)
    print(*names, sep="\n")
    print("unmatched", hex(BASIC), "source", size, source, "target", extent, expected)
