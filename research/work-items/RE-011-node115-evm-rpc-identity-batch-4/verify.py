"""Rebuild #3922's core method registrations and follow both ELF vtable chains."""
import argparse
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SRC = ROOT / "src/evm-rpc/src"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = 0x2a05f60
INPUTS = [SRC / "registration.rs", SRC / "method_router.rs", HERE / "harness.rs",
          HERE / "support.rs", HERE / "Cargo.toml", HERE / "Cargo.lock"]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require, summarize
from elf_index import sections
from fde_extents import eh_frame_records


def build():
    cache = ROOT / "work/regdeps"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--lib", "--offline",
                    "--locked", "--manifest-path", HERE / "Cargo.toml", "--target-dir", cache,
                    "-j4"], check=True)
    deps = cache / "release/deps"
    alloc, = deps.glob("libtikv_jemallocator-*.rlib")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp)
        for src in INPUTS[:3]:
            (path / src.name).write_bytes(src.read_bytes())
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
                        "-C", "codegen-units=1", "--crate-name", "model", "-L", f"dependency={deps}",
                        "--extern", f"tikv_jemallocator={alloc}", "--extern",
                        f"support={cache}/release/libsupport.rlib", "-C", "lto=thin",
                        "-C", "save-temps", "harness.rs", "-o", "modelbin"], cwd=path, check=True)
        obj, = path.glob("modelbin.model*.rcgu.o")
        return ELFFile(io.BytesIO(obj.read_bytes()))


def measure(code, target, rels):
    result = compare(code, target, rels)
    require(result["relocation_qualified"], str(result["non_relocation_difference_offsets"][:12]))
    return result


def rejected(function, *args):
    try:
        function(*args)
    except ValueError:
        return
    raise ValueError("control accepted")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    print(HERE.name, SHA, compiler)
    obj = build()
    symbols = obj.get_section_by_name(".symtab")
    funcs = {s.name: s for s in symbols.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"}
    secs = {s["name"]: s for s in sections(data)}
    fdes = {f["start"]: f for f in eh_frame_records(data)[1]}
    dyn = secs[".rela.dyn"]
    pointers = {a: v for a, kind, v in struct.iter_unpack(
        "<QQq", data[dyn["offset"]:dyn["offset"] + dyn["size"]]) if kind == 8}

    def read(section, va, length):
        sec = secs[section]
        delta = va - sec["address"]
        require(0 <= delta <= sec["size"] - length, f"{va:#x} outside {section}")
        pos = sec["offset"] + delta
        return data[pos:pos + length]

    def links(section):
        for r in obj.get_section_by_name(".rela" + section.name).iter_relocations():
            sym = symbols.get_symbol(r["r_info_sym"])
            idx = sym["st_shndx"]
            dst = obj.get_section(idx) if isinstance(idx, int) else None
            yield r, dst, sym["st_value"], sym.name or dst.name

    records, routes, bodies = [], [], bytearray()

    def check(kind, method, start, section):
        fde = fdes[start]
        end = fde["end"]
        symbol = section.name.removeprefix(".text.")
        code = section.data()
        require(funcs[symbol]["st_size"] == len(code) and funcs[symbol]["st_value"] == 0,
                "partial object section")
        target = read(".text", start, end - start)
        rels, edges, targets = [], [], []
        for r, dest, value, name in links(section):
            off, typ, addend = r["r_offset"], r["r_info_type"], r["r_addend"]
            require(typ in (2, 4, 9), "unsupported mask")
            rels.append(dict(offset=off, type=typ, addend=addend, width=4))
            va = start + off + 4 + struct.unpack_from("<i", target, off)[0]
            targets.append(dict(symbol=name, va=hex(va)))
            edges.append((va, dest, value + addend + 4))
        print(kind, method, hex(start), len(code), len(target))
        comparison = measure(code, target, rels)
        rejected(measure, bytes([code[0] ^ 1]) + code[1:], target, rels)
        rejected(measure, code[:-1], target, rels)
        rejected(measure, code, target, rels[1:])
        records.append(dict(name=f"{method} {kind}", kind=kind, start=start, end=end,
                            symbol=symbol, fde=fde, source_offset=len(bodies),
                            source_body_sha256=digest(code), target_body_sha256=digest(target),
                            relocations=rels, references=targets, comparison=comparison))
        bodies.extend(code)
        return edges

    def vtable(edge, slots):
        va, section, offset = edge
        require(offset == 0 and section.name.startswith(".data.rel.ro."), "object table")
        source = section.data()
        size = (3 + len(slots)) * 8
        require(len(source) == size and source[8:24] == read(".data.rel.ro", va + 8, 16),
                "vtable size/alignment")
        methods = {}
        for r, dest, value, _ in links(section):
            require(r["r_info_type"] == 1 and value + r["r_addend"] == 0, "table edge")
            off = r["r_offset"]
            methods[off] = (pointers[va + off], dest, 0)
        require(set(methods) == {0, *slots}, "vtable slots")
        return methods

    closure = json.loads((HERE.parent / "RE-011-node115-evm-rpc-closure/records.json").read_text())
    require(closure["target"]["sha256"] == SHA, "closure target")
    known = {int(f["start"], 16): f["size"] for f in closure["referencing_fdes"]}
    literals = {int(m["rodata_va"], 16): m["method"] for m in closure["rpc_methods"]}
    builder, = [name for name in funcs if "12registration5build17" in name]
    edges = check("builder", "core", BASE, obj.get_section_by_name(".text." + builder))
    require(len(edges) == 82 and edges[0][0] == 0x2d0ea50, "builder edges")
    for index in range(26):
        literal, reg, free = edges[1 + 3 * index:4 + 3 * index]
        va, section, offset = literal
        name = literals[va]
        text = name.encode()
        length_at = BASE + (34 if index == 0 else 91 + (index - 1) * 54)
        require(int.from_bytes(read(".text", length_at, 4), "little") == len(text), "name length")
        require(read(".rodata", va, len(text)) == section.data()[offset:offset+len(text)] == text,
                "method literal")
        require(free[0] == 0x64df4a0 and reg[2] == 0, "cleanup or register offset")
        refs = check("registration", name, reg[0], reg[1])
        require([e[0] for e in refs] == [0x64df480, refs[1][0], 0x64e2198, 0x64df490,
                                         0x64e6eb8, 0x63f0a50, 0x64df4c0], "registration edges")
        descriptor = vtable(refs[1], [24, 32, 40])
        require(descriptor[32] == descriptor[40], "Fn and FnMut")
        tag = int.from_bytes(read(".text", reg[0]+121, 4), "little")
        require(tag in (0, 1), "descriptor tag")
        route = dict(method=name, literal=hex(va), register=hex(reg[0]), tag=tag,
                     descriptor=hex(refs[1][0]), once=hex(descriptor[24][0]),
                     callback=hex(descriptor[40][0]))
        routes.append(route)
        if not tag:
            continue
        cb = check("callback", name, *descriptor[40][:2])
        once = check("FnOnce", name, *descriptor[24][:2])
        require([e[0] for e in cb] == [0x64df480, 0x64df508, cb[2][0], 0x64df490,
                                      cb[4][0], 0x63f0a50, 0x64df4c0], "callback edges")
        require([e[0] for e in once] == [0x64df480, 0x64df508, 0x64e6eb8, cb[2][0],
                                        0x64df490, cb[4][0], 0x64e6eb8, 0x63f0a50,
                                        0x64df4c0, 0x64df4c0], "FnOnce edges")
        require(cb[2] == once[3], "different future tables")
        future = vtable(cb[2], [24])
        require(cb[4] == once[5] == future[0], "unwind drop mismatch")
        poll = future[24][0]
        require(poll in known and known[poll] == fdes[poll]["end"] - poll, "unknown poll")
        route.update(future=hex(cb[2][0]), drop=hex(future[0][0]), poll=hex(poll),
                     size=int.from_bytes(read(".data.rel.ro", cb[2][0]+8, 8), "little"))
    require(len({r["start"] for r in records}) == 57 and
            len({r.get("poll") for r in routes}) == 16, "duplicate or missing route")
    print("All bodies rejected opcode, extent and missing-relocation controls.")
    totals = summarize([r["comparison"] for r in records])
    print(totals)
    doc = dict(packet=HERE.name, component="evm-rpc", issue=3922, target_sha256=SHA,
               compiler=compiler, inputs={str(p.relative_to(ROOT)): digest(p.read_bytes())
                                          for p in INPUTS}, routes=routes, totals=totals, records=records)
    for name, value in [("records.json", (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()),
                        ("bodies.bin", bodies)]:
        if args.write:
            (HERE / name).write_bytes(value)
        else:
            require((HERE / name).read_bytes() == value, f"rebuild drift: {name}")


if __name__ == "__main__":
    main()
