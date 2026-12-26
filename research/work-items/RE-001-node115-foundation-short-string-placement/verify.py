"""RE-001 #3906. Place the packer from compiler relocations before comparing its body."""
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from freeze_snapshot_115 import read_va, relative_relocations

OLD = HERE.parent / "RE-001-node115-shortstring-object-closure"
closure = runpy.run_path(str(OLD / "verify.py"))
require = closure["require"]
PC = 0x15472B0
SRC = "src/node115-base/src/short_string.rs"
RUST = "rustc 1.95.0 (59807616e 2026-04-14)"


def compile_object(out):
    require(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip() == RUST,
            "compiler version")
    subprocess.run(["rustc", "+1.95.0", "--crate-type=rlib", "--edition=2021", "--emit=obj",
                    "-Copt-level=3", "-Coverflow-checks=yes", "-Clto=thin",
                    "--remap-path-prefix=src/node115-base=base", SRC, "-o", out],
                   cwd=ROOT, check=True)


def place(obj, meta, target, links):
    # No read of the target function or its displacements here.
    secs = sections(obj)
    data = {s["name"]: obj[s["offset"]:s["offset"] + s["size"]] for s in secs}
    rels = {secs[e["SectionIndex"]]["name"]: [x["Relocation"] for x in e["Relocs"]]
            for e in meta["Relocations"]}
    sym, = (s["Symbol"] for s in meta["Symbols"]
            if closure["PACKER"] in s["Symbol"]["Name"]["Name"]
            and s["Symbol"]["Type"]["Name"] == "Function")
    text = sym["Section"]["Name"]
    body = bytearray(data[text])
    require(sym["Value"] == 0 and sym["Size"] == len(body) == 89, "packer extent")
    got, = (s for s in sections(target) if s["name"] == ".got")
    rodata, = (s for s in sections(target) if s["name"] == ".rodata")
    pool = target[rodata["offset"]:rodata["offset"] + rodata["size"]]
    helpers = json.loads((OLD / "results.json").read_bytes())["source_built_core_helpers"]
    entries = {sym["Name"]["Name"]: PC}
    for helper in helpers:
        entry = int(helper["start"], 16)
        raw = bytes.fromhex(helper["target_body"])
        require(read_va(target, entry, len(raw)) == raw, "helper body")
        name, = (s["Symbol"]["Name"]["Name"] for s in meta["Symbols"]
                 if s["Symbol"]["Name"]["Name"].endswith(helper["symbol_suffix"]))
        entries[name] = entry

    fields = []
    for rel in rels[".rela" + text]:
        name = rel["Symbol"]["Name"]
        off = rel["Offset"]
        kind = rel["Type"]["Value"]
        addend = rel["Addend"] % (1 << 64) - (1 << 64)
        require(addend == -4 and body[off:off+4] == bytes(4), "relocation field")
        if kind == 9:
            dest, = (va for va, entry in links.items() if entry == entries[name]
                     and got["address"] <= va < got["address"] + got["size"])
        else:
            require(kind == 2, "location relocation")
            path_rel, = rels[".rela" + name]
            require(path_rel["Offset"] == 0 and path_rel["Type"]["Value"] == 1, "path relocation")
            raw = data[name]
            ptr, size, _, _ = struct.unpack("<QQII", raw)
            start = path_rel["Addend"]
            path = data[path_rel["Symbol"]["Name"]][start:start+size]
            require(ptr == 0 and path == b"base/src/short_string.rs", "path bytes")
            path_va = rodata["address"] + pool.index(path)
            require(pool.count(path) == 1, "unique path")
            dest, = (va for va, entry in links.items()
                     if entry == path_va and read_va(target, va, len(raw)) == raw)
        struct.pack_into("<i", body, off, dest + addend - (PC + off))
        fields.append(dict(offset=off, symbol=name, kind=rel["Type"]["Name"],
                           addend=addend, destination=hex(dest)))
    require(len(fields) == 5, "field count")
    return bytes(body), fields


def place_frame(frame, frame_va, cie_va):
    # DWARF32 backward CIE distance and signed PC-relative initial location.
    result = bytearray(frame)
    struct.pack_into("<Ii", result, 4, frame_va + 4 - cie_va, PC - (frame_va + 8))
    return bytes(result)


def rebuild(target, obj, meta):
    require(hashlib.sha256(target).hexdigest() == closure["DIGEST"], "node #115 digest")
    body, fields = place(obj, meta, target, relative_relocations(target))
    require(body == read_va(target, PC, len(body)), "placed body")
    # Decode the linked operands only as an independent cross-check after placement.
    result = closure["compare"](obj, target, meta)
    frame = place_frame(bytes.fromhex(result["source_fde"]), int(result["target_fde_va"], 16),
                        int(result["target_cie_va"], 16))
    require(frame.hex() == result["target_fde"], "placed FDE")
    result.update(compiler=RUST, fields=fields, placed_fde=frame.hex(),
                  placed_sha256=hashlib.sha256(body).hexdigest(), placed_equal_bytes=len(body))
    return result, body


EXPECTED_LINKED_EXACT = ['#[global_allocator]', 'static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;', '', 'fn main() {', '    #[cfg(wrapper)]', '    std::hint::black_box(short_string::try_pack_short_string as fn(&str) -> Option<u128>);', '    std::hint::black_box(short_string::short_string_pack_rec as fn(&[u8], usize) -> u128);', '}']

def linked_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_LINKED_EXACT else 'linked.rs'


def run():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if linked_exact_mismatch(open(_exact_dir / 'linked.rs').read().splitlines()):
        raise AssertionError('linked.rs exact mismatch')
    target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
        path = Path(d) / "short_string.o"
        compile_object(path)
        return rebuild(target, path.read_bytes(), closure["metadata"](path))


if __name__ == "__main__":
    result, body = run()
    for name, value in [("records.json", json.dumps(result, indent=2)), ("placed.hex", body.hex())]:
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(value + "\n")
        else:
            require((HERE / name).read_text() == value + "\n", name)
    print(HERE.name, result["target_sha256"])
    print("0x15472b0: object 69/89, placed 89/89, two Locations, CIE and placed FDE equal")
