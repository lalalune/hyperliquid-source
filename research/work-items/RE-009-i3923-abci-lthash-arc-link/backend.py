"""Second link using rocksdb 0.21.0 and bindings only. No binary executes."""
import io
import shutil
import subprocess
import sys

from elftools.elf.elffile import ELFFile

import revm
from revm import WORK, HERE, READERS, KEYS, c, h, u, SHA, sha, require

ROCKS = WORK/"RE-009-node115-db-table-delete"
PINS = {0x3d5e960: "10get_pinned17h", 0x3d5eba0: "5write17h"}
DELETES = {0x3d4c310: "13erase_account17h", 0x3d4c6a0: "10erase_slot17h"}


def configure(p, commands):
    package = p/"probe"
    (package/"src").mkdir(parents=True)
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copy(ROCKS/name, package/name)
    shutil.copytree(ROCKS/"rocks-sys", package/"rocks-sys")
    shutil.copy(WORK/"RE-009-i3910-pinned-account-read/main.rs", package/"src")
    build = ("cargo +1.95.0 build --manifest-path probe/Cargo.toml --target-dir db-target "
                        "--offline --locked -j2 --release -p rocksdb").split()
    subprocess.run(build, cwd=p, check=True)
    libs = "db-target/release/deps"
    lib, = (p/libs).glob("librocksdb-*.rlib")
    cmd = commands[-1]
    cmd[cmd.index("-Ccodegen-units=16")] = "-Ccodegen-units=3"
    cmd.extend(["-L", "dependency="+libs, "--extern", "rocksdb="+libs+"/"+lib.name])
    return build


def compare(p, node, t, source, commands):
    paths = [path for pattern in ("linked.linked*", "linked.rocksdb*") for path in p.glob(pattern+".rcgu.o")]
    funcs = h.functions(paths, "", strict=False)
    linked = (p/"linked").read_bytes()
    elf = ELFFile(io.BytesIO(linked))
    text = elf.get_section_by_name(".text")
    symbols = elf.get_section_by_name(".symtab")
    rows, addresses, code = {}, {}, {}
    for va, token in {**READERS, **DELETES, **PINS}.items():
        fn, = [f for f in funcs if token in f.name and len(f.body) == len(t.body(va))]
        row = h.match(node, va, fn)
        require(row and row["consistent"] and t.body(va) == node.body(va), hex(va))
        sym, = symbols.get_symbol_by_name(fn.name)
        addr = sym["st_value"]
        i = addr-text["sh_addr"]
        data = text.data()[i:i+sym["st_size"]]
        require(h.byte_progress.compare(fn.body, data, fn.relocations)["relocation_qualified"], hex(va))
        addresses[va], code[va] = addr, data
        obj = ELFFile(io.BytesIO(fn.obj.data))
        table = obj.get_section_by_name(".gcc_except_table."+fn.name).data()
        row.update(linked_va=addr, linked_sha256=sha(data), lsda_hex=table.hex())
        rows[hex(va)] = row
    revm.frames(t, elf, rows, linked)
    c.GRAPH = {va: [0x3d5e960 if va in READERS else 0x3d5eba0] for va in [*READERS, *DELETES]}
    calls = c.links(elf, rows, addresses, code)
    negative = []
    for va, token in {**KEYS, 0x3d9e820: "6concat17h"}.items():
        fn, = [f for f in funcs if token in f.name]
        require(len(fn.body) != len(t.body(va)), "review changed extent")
        negative.append([hex(va), len(fn.body), len(t.body(va)), sha(fn.body)])
    return dict(target=SHA, source_sha256=sha(source.encode()), commands=commands,
                calls=calls, rows=rows, mismatches=negative)


if __name__ == "__main__":
    node, target = h.Node(), u.Target()
    result = revm.build(node, target, sys.modules[__name__])
    require(result == revm.build(node, target, sys.modules[__name__]), "drift")
    print(SHA)
    for va, row in result["rows"].items():
        print(va, row["comparison"])
    for call in result["calls"]:
        print("target and probe", *map(hex, call))
    for mismatch in result["mismatches"]:
        print("mismatch", *mismatch)
    print("five displacement edits rejected")
    path = HERE/"backend.json"
    if "--record" in sys.argv:
        path.write_bytes(h.dump(result))
    require(path.read_bytes() == h.dump(result), "record drift")
