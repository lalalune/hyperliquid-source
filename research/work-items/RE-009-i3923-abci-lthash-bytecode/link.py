"""Bind the bytecode caller to the same XOF used by slot and account updates."""
from pathlib import Path
import shutil
import subprocess as sp
import sys
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile
from byte_update import START, HERE, LAYOUT
import chain as c
from chain import h, u, require, sha, SHA

ENCODER = 0x3c29210
SLOW = 0x5bde820
SYMS = {**c.SYMS, START: "change_code", ENCODER: "10code_entry17h"}


def linked(p, node):
    paths = list(sorted(p.glob("linked.linked*.rcgu.o"))) + list(sorted(p.glob("linked.blake3*.rcgu.o")))
    functions = h.functions(paths, "", strict=False)
    with (p/"linked").open("rb") as stream:
        elf = ELFFile(stream)
        text = elf.get_section_by_name(".text")
        symbols = elf.get_section_by_name(".symtab")
        addresses, code, rows = {}, {}, {}
        for va, token in SYMS.items():
            fn, = [f for f in functions if token in f.name and len(f.body) == len(node.body(va))]
            row = h.match(node, va, fn)
            require(row and row["consistent"], hex(va))
            if va == START:
                require(fn.body == (HERE/"body.bin").read_bytes(), "caller changed")
            sym, = symbols.get_symbol_by_name(fn.name)
            addr = sym["st_value"]
            i = addr - text["sh_addr"]
            data = text.data()[i:i+sym["st_size"]]
            require(h.byte_progress.compare(fn.body, data, fn.relocations)["relocation_qualified"],
                    "linked body changed")
            addresses[va], code[va] = addr, data
            row.update(linked_va=addr, linked_sha256=sha(data))
            rows[hex(va)] = row
        slow, = {r["symbol"] for r in rows[hex(START)]["bindings"] if r["node"] == hex(SLOW)}
        sym, = symbols.get_symbol_by_name(slow)
        require(sym["st_size"] == 30 and len(node.body(SLOW)) == 273, "expected cleanup mismatch")
        addresses[SLOW] = sym["st_value"]
        calls = c.links(elf, rows, addresses, code)
        require(len(calls) == 32, "edge count")
        return dict(rows=rows, calls=calls, unmatched=dict(target=SLOW, probe=addresses[SLOW],
                    target_size=len(node.body(SLOW)), probe_size=sym["st_size"]))


def build(node):
    extension = (HERE/"code.rs").read_text().replace("fn change(", "fn change_code(")
    extension = extension.replace("ext_code_entry(k, v)", "[k.to_vec(), (*v).original().to_vec()].concat()")
    source = (c.inputs() + extension).replace("change as", "change_code as *const (), code_entry as *const (), change as")
    with TemporaryDirectory(dir="work") as path:
        p = Path(path)
        for name in ["Cargo.toml", "Cargo.lock"]:
            shutil.copy(c.HERE/name, p/name)
        shutil.copy(HERE/"layout.rs", p)
        (p/"linked.rs").write_text(source)
        (p/"allocator.rs").write_text(u.lt.PROBE.read_text().split("use std::io::")[0])
        sp.run(c.CARGO.split(), cwd=p, check=True)
        sp.run(LAYOUT, cwd=p, check=True)
        deps = Path("target/release/deps")
        lib, = sorted((p/deps).glob("libblake3-*.rlib"))
        cmd = c.CMD.format(lib=deps/lib.name, deps=deps) + " --extern layout=liblayout.rlib"
        sp.run(cmd.split(), cwd=p, check=True)
        return dict(target=SHA, source_sha256=sha(source.encode()), cargo=c.CARGO,
                    layout=LAYOUT, command=cmd, **linked(p, node))


if __name__ == "__main__":
    node, t = h.Node(), u.Target()
    for va in [*SYMS, SLOW]:
        require(t.fdes[va]["end"] == va + len(node.body(va)) and
                t.body(va) == node.body(va), "decoded extent")
    c.GRAPH[START] = [ENCODER, c.XOF, SLOW, ENCODER, c.XOF, SLOW, SLOW]
    c.GRAPH[ENCODER] = [0x3d9e820, 0x3d102b0]
    result = build(node)
    require(result == build(node), "link drift")
    print(SHA, result["cargo"], " ".join(LAYOUT), result["command"], sep="\n")
    for k, row in result["rows"].items():
        print(k, row["comparison"])
    for call in result["calls"]:
        print("target and probe", *map(hex, call))
    print("mismatch", result["unmatched"])
    print("32 linked displacement edits rejected")
    record = HERE/"link.json"
    if "--record" in sys.argv:
        record.write_bytes(h.dump(result))
    require(record.read_bytes() == h.dump(result), "record drift")
