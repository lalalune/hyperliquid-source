"""Check four short BLST assembly functions plus an independent CPU word placement in node #115."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
BLST = PACKET.parent / "RE-002-node115-blst-portable-link"
DB = PACKET.parent / "RE-002-node115-rocksdb-snappy-source-link"
SOURCES = ("blst_sha256_bcopy", "add_mod_384", "sub_mod_384", "quot_rem_64")
HELPER = "265e9e01e56bdd7ea2159dd502c89d662b4aeb7d34597cc674c121926ef41c0e"
if sha256((BLST / "compare.py").read_bytes()).hexdigest() != HELPER:
    raise ValueError("BLST linker changed")
prior = SimpleNamespace(**runpy.run_path(str(BLST / "compare.py")))
require, digest = prior.require, prior.digest
FDE = PACKET.parent / "RE-002-node115-zstd-source-link/rebuild.py"
require(digest(FDE.read_bytes()) == "0d06b22022a5b3fd31fd5d530df41d8a18f8584304d8cf4d98839fb0c457ac58", "FDE reader")
frames = runpy.run_path(str(FDE))["fde_extents"]


def rebuild(args, tmp):
    node = (prior.ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(node) == prior.TARGET and digest(args.crate.read_bytes()) == prior.ARCHIVE, "inputs")
    fdes = {r["start"]: r for r in frames(node)[1] if r["section"] == ".text"}
    with tarfile.open(args.crate) as archive:
        archive.extractall(tmp, filter="data")
    folder = tmp / "blst-0.3.17/blst"
    for name, flag, src in [("assembly", "-D__BLST_PORTABLE__", "build/assembly.S"),
                            ("cpuid", "-fcf-protection=full", "src/cpuid.c")]:
        subprocess.run([args.cc, flag, "-fPIC", "-O3", "-c", folder / src, "-o", tmp / (name+".o")], check=True)
    obj = prior.Image((tmp / "assembly.o").read_bytes())
    target = prior.Image(node)
    raw = obj.body(".text")
    fields = [off for off, _, _ in prior.RELA.iter_unpack(obj.body(".rela.text"))]
    section = ELFFile(io.BytesIO(obj.data))
    symbols = section.get_section_by_name(".symtab")

    def fixed(name):
        symbol, = symbols.get_symbol_by_name(name)
        pos, size = symbol["st_value"], symbol["st_size"]
        require(symbol["st_info"]["type"] == "STT_FUNC" and size > 0 and
                section.get_section(symbol["st_shndx"]).name == ".text", "source function")
        require(not any(off < pos + size and pos < off + 4 for off in fields), "unrelocated source extent")
        return pos, raw[pos:pos+size]

    offset, anchor = fixed("ctx_inverse_mod_384")
    base = target.unique_base(".text", anchor) - offset
    table = target.unique_base(".rodata", obj.body(".rodata"))
    text_base = target.sections[".text"]["address"]
    text = target.body(".text")
    records, image = [], bytearray()
    for name in SOURCES:
        off, code = fixed(name)
        start = base + off
        end = start + len(code)
        captured = text[start-text_base:end-text_base]
        negative = bytearray(code)
        negative[0] ^= 1
        require(fdes[start]["end"] == end and code == captured and negative != captured, "raw FDE " + name)
        build = dict(unit="assembly.o", symbol=name, section_offset=off, fields=[], control_sha256=digest(negative))
        records.append(dict(id=f"node115-blst-assembly-{start:x}", start=start, end=end, offset=len(image),
                            fde=fdes[start]["fde"], sha256=digest(code), unlinked_sha256=digest(code),
                            before_raw_equal_bytes=len(code), builds=[build]))
        image.extend(code)

    # Independently place the feature COMMON between the final preceding GOT-referenced BSS and RocksDB.
    data = (DB / "linked-comparison.json").read_bytes()
    require(digest(data) == "86a31e3bec91a69b8e58786cd9fc05d42eea1e2009b1f65f617417a417b8b45e", "BSS witness")
    stop = json.loads(data)["sections"][".bss"]["first"]
    relative = {p: a for p, kind, a in prior.RELA.iter_unpack(target.body(".rela.dyn")) if kind == 8}
    got = target.sections[".got"]
    lower = target.sections[".bss"]["address"]
    slots = sorted(v for p, v in relative.items() if got["address"] <= p < got["address"]+got["size"]
                   and lower <= v < stop)
    require(slots[-1]-slots[-2] == 8 and slots[-1] % 8 == 0, "preceding GOT references")
    common, = symbols.get_symbol_by_name("__blst_platform_cap")
    width = common["st_size"]
    require(common["st_shndx"] == "SHN_COMMON" and width == common["st_value"] == 4, "CPU word alignment")
    candidate = slots[-1] + 8
    slot = target.sections[".init_array"]["address"] + 2*8
    ctor = relative[slot]
    trials = []
    for address in range(slots[-1]+width, stop, width):
        linked = prior.link(tmp, args.ld, base, ctor, table, address)
        assembly = linked.body(".text")
        initializer = linked.body(".text.startup")
        pairs = ((base, assembly), (ctor, initializer))
        errors = [sum(a != b for a, b in zip(source, text[v-text_base:v-text_base+len(source)], strict=True))
                  for v, source in pairs]
        trials.append(dict(address=address, assembly_errors=errors[0], initializer_errors=errors[1],
                           linked_sha256=digest(assembly + initializer)))
        if address == candidate:
            require((BLST / "linked-code.bin").read_bytes() == assembly + initializer and not any(errors),
                    "independent BLST link")
        else:
            require(all(errors), "alternate BSS control")
    require(len(trials) == 5 and candidate < stop, "tested feature word placements")
    report = dict(target_sha256=prior.TARGET, crate_sha256=prior.ARCHIVE, assembly_sha256=digest(obj.data),
                  assembly_base=base, table_base=table, cpu_initializer=ctor, constructor_slot=slot,
                  preceding_bss=slots[-2:], rocksdb_bss=stop, cpu_word=candidate, placements=trials,
                  code_bytes=len(image), code_sha256=digest(image), records=records)
    return {"linked-code.bin": image, "linked-comparison.json": (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("crate", type=Path)
    parser.add_argument("--cc", required=True, type=lambda p: Path(p).resolve())
    parser.add_argument("--ld", required=True, type=lambda p: Path(p).resolve())
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args, Path(tmp))
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "different " + name)
        print(digest(data), name)


if __name__ == "__main__":
    main()
