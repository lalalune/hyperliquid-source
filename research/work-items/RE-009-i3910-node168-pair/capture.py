"""Build the snapshot record in one codegen unit and extract its unlinked sections."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RECORD = "src/node115-db/src/snapshot.rs"
SHIM = "research/work-items/RE-009-i3910-storage-snapshot-drops-wave2/jem_shim.rs"
FLAGS = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
         "-Ccodegen-units=1"]


def check(ok, message):
    if not ok:
        raise ValueError(message)


def build():
    with tempfile.TemporaryDirectory() as temp:
        dst = Path(temp)
        for source in (ROOT / RECORD, ROOT / SHIM, HERE / "probe.rs"):
            shutil.copyfile(source, dst / source.name)
        for args in (["--crate-type=rlib", "--crate-name=jem_shim", "jem_shim.rs",
                      "-o", "libjem_shim.rlib"],
                     ["--crate-type=bin", "--crate-name=node168_pair", "--emit=obj",
                      "--extern", "jem_shim=libjem_shim.rlib", "-o", "unlinked.o", "probe.rs"]):
            print("+", " ".join(FLAGS + args), flush=True)
            subprocess.run(FLAGS + args, cwd=dst, check=True, env=dict(os.environ, CARGO_NET_OFFLINE="true"))
        return (dst / "unlinked.o").read_bytes()


def rels(obj, sec):
    symtab = obj.get_section_by_name(".symtab")
    entries = obj.get_section_by_name(".rela" + sec.name)
    if entries:
        for rel in entries.iter_relocations():
            sym = symtab.get_symbol(rel["r_info_sym"])
            name = sym.name or obj.get_section(sym["st_shndx"]).name
            yield rel["r_offset"], rel["r_info_type"], rel["r_addend"], name


def unwind(obj, symbol):
    sec = obj.get_section_by_name(".eh_frame")
    data, fields = sec.data(), list(rels(obj, sec))
    text = ".text." + symbol
    fde, = [p - 8 for p, _, _, n in fields if n == text]
    cie = fde + 4 - struct.unpack_from("<I", data, fde + 4)[0]
    table = obj.get_section_by_name(".gcc_except_table." + symbol)
    check(not list(rels(obj, table)), "unresolved exception table")
    result = dict(lsda=table.data().hex())
    for key, pos, n, expected in (
        ("cie", cie, 32, [(19, 2, 0, "DW.ref.rust_eh_personality")]),
        ("fde", fde, 104, [(8, 2, 0, text), (17, 2, 0, table.name)]),
    ):
        check(struct.unpack_from("<I", data, pos)[0] + 4 == n, f"{key} length")
        actual = [(p-pos, k, a, s) for p, k, a, s in fields if pos <= p < pos+n]
        check(actual == expected, f"{key} relocations")
        result[key] = dict(offset=pos, raw=data[pos:pos+n].hex(), fields=actual)
    ptr = obj.get_section_by_name(".data.DW.ref.rust_eh_personality")
    check(list(rels(obj, ptr)) == [(0, 1, 0, "rust_eh_personality")], "personality")
    return result


def extract(blob):
    obj = ELFFile(BytesIO(blob))
    check(obj["e_machine"] == "EM_X86_64" and obj["e_type"] == "ET_REL", "object identity")
    funcs = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
             if s["st_info"]["type"] == "STT_FUNC" and isinstance(s["st_shndx"], int)]
    record, = [s for s in funcs if "drop_in_place$LT$node168_pair..snapshot..Record$GT$" in s.name]
    vector, = [s for s in funcs if "drop_elements" in s.name]
    slice_drop, = [s for s in funcs if "$u5b$node168_pair..snapshot..Record$u5d$" in s.name]
    results = {}
    for key, sym, size in (("record", record, 297), ("vector", vector, 119), ("slice", slice_drop, 103)):
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        check(sym["st_value"] == 0 and sym["st_size"] == len(raw) == size, "complete STT_FUNC")
        fields = []
        for off, kind, add, symbol in rels(obj, sec):
            role = symbol
            if symbol.endswith("16panic_in_cleanup"):
                role = "panic_in_cleanup"
            if symbol == ".text." + record.name:
                role = "record"
            check(role in ("_rjem_sdallocx", "_Unwind_Resume", "record", "panic_in_cleanup"),
                  "unknown reference")
            check(kind == (4 if role in ("record", "_Unwind_Resume") else 9) and
                  add == -4 and raw[off:off+4] == bytes(4), "ordinary RELA")
            fields.append(dict(offset=off, kind=kind, width=4, addend=add, role=role, symbol=symbol))
        check(len(fields) == (9 if key == "record" else 4), "field count")
        results[key] = dict(symbol=sym.name, raw=raw.hex(), fields=fields)
        print(key, size, "bytes", len(fields), "RELA", sha256(raw).hexdigest())
    # Both local recursive calls are already assembled in this ET_REL.
    for offset in (97, 209):
        code = bytes.fromhex(results["record"]["raw"])
        check(code[offset-1] == 0xe8 and struct.unpack_from("<i", code, offset)[0] == -offset-4,
              "local recursive call")
    return dict(inputs={p: sha256((ROOT / p).read_bytes()).hexdigest() for p in (RECORD, SHIM)},
                probe_sha256=sha256((HERE / "probe.rs").read_bytes()).hexdigest(),
                templates=results, frame=unwind(obj, record.name))


def main(write):
    version = subprocess.check_output(FLAGS[:2] + ["-vV"], text=True)
    check("host: x86_64-unknown-linux-gnu" in version and
          "commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "rustc version")
    print(version.rstrip())
    print("pyelftools", elftools.__version__)
    first = build()
    check(first == build(), "different objects from two builds")
    print("two equal ET_REL objects", len(first), sha256(first).hexdigest())
    encoded = json.dumps(extract(first), indent=2).encode() + b"\n"
    path = HERE / "compiler.json"
    if write:
        path.write_bytes(encoded)
    check(encoded == path.read_bytes(), "compiler.json drift")
    print(path.name, sha256(encoded).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", action="store_true")
    main(parser.parse_args().record)
