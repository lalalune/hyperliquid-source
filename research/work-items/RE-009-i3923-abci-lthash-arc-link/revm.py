"""Check the three linked cleanup edges with the licensed REVM dependency."""
from pathlib import Path
import shutil
import struct
import subprocess as sp
import sys
import tarfile
from tempfile import TemporaryDirectory
import tomllib

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WORK = Path("research/work-items").resolve()
sys.path.insert(0, str(WORK/"RE-009-i3923-abci-lthash-bytecode"))
from link import c, h, u, SHA, require, sha, START, ENCODER, SLOW, SYMS

READERS = {0x3d48700: "9slot_read17h", 0x3d48830: "9code_read17h", 0x3d48970: "12account_read17h"}
CODE = WORK/"RE-009-i3923-abci-lthash-bytecode"
PRIOR = WORK/"RE-002-node115-tokio-revm-bytecode-arc"
W2 = WORK/"RE-002-node115-thinlto-wave2-census/w2b"
W3 = WORK/"RE-002-node115-thinlto-wave3-census/w3_alloy25"
BUILD = ("cargo +1.95.0 build --release --offline --locked -j2 --target x86_64-unknown-linux-gnu "
         "--manifest-path w2/Cargo.toml -p alloy-primitives -p bitvec -p once_cell -p serde")


def crates(p):
    require(sha((W2/"Cargo.lock").read_bytes()) ==
            "43169298e1e24882dc36e5a5bb11e35e3026334ada8122cd64d75defeba3b3d7", "Wave 2 lock")
    lock = (W3/"Cargo.lock").read_bytes()
    require(sha(lock) == "e1816dc1d858037ab3d1ec08ceac4c05aa40065b36db2c2932586414fc230e22", "Wave 3 lock")
    packages = tomllib.loads(lock.decode())["package"]
    for name in ["revm-primitives", "revm-bytecode"]:
        row, = [r for r in packages if r["name"] == name and r["version"] == "43.0.0"]
        path, = Path.home().glob(f".cargo/registry/cache/index.crates.io-*/{name}-43.0.0.crate")
        require(sha(path.read_bytes()) == row["checksum"], name)
        with tarfile.open(path) as archive:
            archive.extractall(p, filter="data")
    shutil.copytree(W2, p/"w2", ignore=shutil.ignore_patterns("target"))
    sp.run(BUILD.split(), cwd=p, check=True)


def location(node, fn, row, target):
    field, = [f for f in row["bindings"] if f["kind"] == 2]
    require(field["node"] == hex(target), "Location VA")
    index, = [i for i, sec in enumerate(fn.obj.secs) if sec["name"] == field["symbol"]]
    ref, = h.fields_of(fn.obj, index)
    require((ref["offset"], ref["kind"], ref["addend"]) == (0, 1, 0), "Location path pointer")
    size, line, col = struct.unpack_from("<QII", fn.obj.read(index), 8)
    size2, line2, col2 = struct.unpack_from("<QII", node.read(target, 24), 8)
    path = fn.obj.read(ref["section"])[:size]
    other = node.read(node.pointers[target], size2)
    require(path.endswith(b"revm-bytecode-43.0.0/src/bytecode/mod.rs") and
            other.endswith(b"z_vendor/revm-bytecode/src/bytecode/mod.rs") and
            (line, col) == (line2, col2) == (342, 25), "source attribution")
    return [target, line, col, size, size2]


def inspect(p, node):
    paths = [path for pattern in ("linked.linked*", "linked.blake3*", "linked.revm_bytecode*")
             for path in p.glob(pattern+".rcgu.o")]
    funcs = h.functions(paths, "", strict=False)
    with (p/"linked").open("rb") as stream:
        elf = ELFFile(stream)
        text = elf.get_section_by_name(".text")
        symbols = elf.get_section_by_name(".symtab")
        rows, addresses, code = {}, {}, {}
        for va, token in {**SYMS, **READERS, SLOW: "9drop_slow17h"}.items():
            fn, = [f for f in funcs if token in f.name and len(f.body) == len(node.body(va))]
            row = h.match(node, va, fn)
            require(row and row["consistent"], hex(va))
            if va in [START, SLOW]:
                require(fn.body == ((CODE if va == START else PRIOR)/"body.bin").read_bytes(), hex(va))
            if va in [START, ENCODER]:
                row["location"] = location(node, fn, row, 0x6478270 if va == START else 0x646ec98)
            sym, = symbols.get_symbol_by_name(fn.name)
            addr = sym["st_value"]
            i = addr-text["sh_addr"]
            data = text.data()[i:i+sym["st_size"]]
            require(h.byte_progress.compare(fn.body, data, fn.relocations)["relocation_qualified"],
                    "linked body changed")
            addresses[va], code[va] = addr, data
            row.update(linked_va=addr, linked_sha256=sha(data))
            rows[hex(va)] = row
        calls = c.links(elf, rows, addresses, code)
        require(len(calls) == 40 and [a for a,b,_,_ in calls if b == SLOW] ==
                [0x3c28bfe, 0x3c28d30, 0x3c28d65], "slow paths")
        return calls, rows


def build(node):
    part = (CODE/"code.rs").read_text().replace("fn change(", "fn change_code(")
    part = part.replace("use layout::Code;", "use revm_bytecode::Bytecode as Code;")
    part = part.replace("ext_code_entry(k, v)", "[k.to_vec(), (*v).original().to_vec()].concat()")
    part = part.replace(".original()", ".original_byte_slice()")
    source = (c.inputs()+part).replace("change as", "change_code as *const (), code_entry as *const (), change as")
    for name in ("slot_read", "account_read", "code_read"):
        i = source.index("#[inline(never)]\nunsafe fn "+name+"(")
        j = source.index("#[inline(never)]", i+1)
        source = source[:i] + source[j:]
    source += (HERE/"readers.rs").read_text()
    source = source.replace("change_code as", "slot_read as *const (), account_read as *const (), "
                            "code_read as *const (), change_code as")
    with TemporaryDirectory(dir="work") as path:
        p = Path(path)
        crates(p)
        for f in ["Cargo.lock", "Cargo.toml"]:
            shutil.copy(c.HERE/f, p/f)
        (p/"linked.rs").write_text(source)
        (p/"allocator.rs").write_text(u.lt.PROBE.read_text().split("use std::io::")[0])
        sp.run(c.CARGO.split(), cwd=p, check=True)
        deps = "w2/target/x86_64-unknown-linux-gnu/release/deps"

        def lib(name):
            item, = (p/deps).glob(f"lib{name}-*.rlib")
            return str(item.relative_to(p))

        search = ["-L", "dependency="+deps, "-L", "dependency=w2/target/release/deps", "-L", "dependency=."]
        common = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes", *search,
                  "--cfg", 'feature="std"', "--cfg", 'feature="serde"', "-Clinker-plugin-lto",
                  "--crate-type=lib", "--extern", "serde="+lib("serde")]
        bdeps = Path("target/release/deps")
        blake, = (p/bdeps).glob("libblake3-*.rlib")
        commands = [
            common + ["--crate-name", "revm_primitives", "--extern", "once_cell="+lib("once_cell"),
                      "--extern", "alloy_primitives="+lib("alloy_primitives"), "revm-primitives-43.0.0/src/lib.rs"],
            common + ["-Copt-level=2", "--crate-name", "revm_bytecode", "--extern", "primitives=librevm_primitives.rlib",
                      "--extern", "bitvec="+lib("bitvec"), "revm-bytecode-43.0.0/src/lib.rs"],
            c.CMD.format(lib=bdeps/blake.name, deps=bdeps).split() + search +
            ["--extern", "revm_bytecode=librevm_bytecode.rlib"],
        ]
        for cmd in commands:
            sp.run(cmd, cwd=p, check=True)
        calls, rows = inspect(p, node)
        return dict(target=SHA, source_sha256=sha(source.encode()), commands=[BUILD.split(), c.CARGO.split(), *commands],
                    calls=calls, rows=rows)


if __name__ == "__main__":
    node, t = h.Node(), u.Target()
    for va in [*SYMS, *READERS, SLOW]:
        require(t.fdes[va]["end"] == va + len(node.body(va)) and t.body(va) == node.body(va), "extent")
    c.GRAPH[START] = [ENCODER, c.XOF, SLOW, ENCODER, c.XOF, SLOW, SLOW]
    c.GRAPH[ENCODER] = [0x3d9e820, 0x3d102b0]
    for reader, callers in [(0x3d48700, [0x3c287d0, 0x3c27a20]), (0x3d48830, [START]),
                            (0x3d48970, [c.START, 0x3c27ba0])]:
        for caller in callers:
            c.GRAPH[caller] = [reader] + c.GRAPH[caller]
        c.GRAPH[reader] = [0x3d9e820]
    result = build(node)
    print(SHA, flush=True)
    require(result == build(node), "link drift")
    for k, row in result["rows"].items():
        print(k, row["comparison"], row.get("location", "none"))
    for call in result["calls"]:
        print("target and probe", *map(hex, call))
    print("40 linked displacement edits rejected")
    record = HERE/"revm.json"
    if "--record" in sys.argv:
        record.write_bytes(h.dump(result))
    require(record.read_bytes() == h.dump(result), "record drift")
