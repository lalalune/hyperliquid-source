"""RE-001 #3906. The L1Map conversion for empty rows keyed by encoded perp asset."""
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
spec = importlib.util.spec_from_file_location(
    "parallel", HERE.parent / "RE-001-parallel-map-3c6d480/census.py")
parallel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(parallel)
par, base, prior = parallel.par, parallel.base, parallel.prior
WINDOW_PREFIX = "node115-foundation-perp-index-rows-"
ROOT, PARENT, SITE = 0x3bcc710, 0x44789d0, 0x4478a10
SORT, PANIC = 0x64e9430, 0x64df4c0
SLOTS = {SORT: 0x36fec50, PANIC: 0x1680cab, 0x64efa28: 0x5cad7b0}
ROLES = [("spec_from_iter", 0x3dafb40), ("dedup_by", 0x3d9a700),
         ("9from_iter", 0x3882f90), ("9shrink_to", 0x4568d20),
         ("insertion_sort_shift_left", 0x43734f0), ("driftsort_main", SORT),
         ("8VecDeque", 0x3cfdc40), ("panic_in_cleanup", PANIC),
         ("3vec3Vec", 0x3cf9de0), ("_Unwind_Resume", par.RESUME), ("panic_in_cleanup", PANIC)]
base.MATCHES = {ROOT: (295, 56)}
par.GOT.update(SLOTS)


def find(directory):
    files, candidates = [], []
    for path in sorted(directory.glob("driver.state*.rcgu.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        if not (obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64"):
            raise AssertionError()
        files.append(obj)
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if (sym["st_size"] and sym.name.startswith("_RINvXC")
                    and "5L1Map" in sym.name and "9from_iter" in sym.name):
                if not ("5Rangej" in sym.name and "4Item" in sym.name and "12FromIterator" in sym.name):
                    raise AssertionError()
                candidates.append((obj, sym))
    root, = candidates
    return files, root


def inspect(folder, frames, read):
    files, (obj, sym) = find(folder/"perp-16")
    sec = par.function(obj, sym)
    row = par.compare(obj, sym, ROOT, ROLES, frames, read)
    code = sec.data()
    target = bytes.fromhex(row["raw_target"])
    if not (len(code) == 295):
        raise AssertionError()
    calls = [pc+n-4-ROOT for pc, n, op, _ in parallel.md.disasm_lite(target, ROOT) if op == "call"]
    if not (calls == [r["offset"] for r in row["relocations"]]):
        raise AssertionError()
    for off in calls:
        if not (target[off-2:off] == b"\xff\x15" if off in (238, 264, 291) else target[off-1] == 232):
            raise AssertionError()
    redirected = bytearray(target)
    struct.pack_into("<i", redirected, 238, SLOTS[SORT]-ROOT-242)
    if not (not prior.equal(ROOT, redirected, code, row["relocations"], row["destinations"])):
        raise AssertionError()
    helpers = []
    rels = obj.get_section_by_name(".rela"+sec.name).iter_relocations()
    for rel, name, dest in zip(rels, row["symbols"], row["destinations"], strict=True):
        if dest in (PANIC, par.RESUME):
            continue
        ref = obj.get_section_by_name(".symtab").get_symbol(rel["r_info_sym"])
        helpers.append(parallel.helper(files, obj, ref, name, SLOTS.get(dest, dest), frames, read))
    print("helpers", [(hex(h["start"]), h["lengths"], len(h["differences"]) if "differences" in h else None) for h in helpers])
    controls = []
    for units in (8, 4):
        _, control = find(folder/f"perp-{units}")
        alt = par.function(*control).data()
        if not (len(alt) != len(code)):
            raise AssertionError()
        controls.append(dict(units=units, symbol=control[1].name, body=alt.hex()))
        print("control", units, len(alt), prior.sha(alt))
    row.update(source_offset=0, outside=len(code)-4*len(calls), helpers=helpers, controls=controls, caller=PARENT,
               site=SITE, call=read(SITE, 5).hex(), rust_source_sha256=prior.sha((folder/"lib.rs").read_bytes()))
    return code, row


def build_delta(records, bodies_sha, census_sha):
    row, = records
    src, doc = str(HERE/"bodies.bin"), str(HERE/"census.json")
    w = dict(id=WINDOW_PREFIX+"3bcc710", target="node115", component="foundation",
             label="L1Map::from_iter, 40-byte perp asset rows from a mapped range",
             start=ROOT, end=row["end"], target_body_sha256=row["target_body_sha256"],
             source=dict(path=src, encoding="binary", offset=0, length=295, body_sha256=row["source_body_sha256"]),
             source_kind="Rust 1.95.0 L1Map iterator collection",
             boundary_basis="Caller and complete FDE, STT_FUNC, actual relocations, CFI and LSDA",
             evidence=doc, relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={src: bodies_sha, doc: census_sha})


def main():
    if not __debug__:
        raise SystemExit("Assertions required")
    sys.path.insert(0, "tools")
    from fde_extents import eh_frame_records
    a, b = map(Path, sys.argv[1:3])
    if not (a.resolve() != b.resolve() and sys.argv[3:] in ([], ["--write"])):
        raise AssertionError()
    image = Path("artifacts/node/115/hl-node").read_bytes()
    if not (prior.sha(image) == base.SHA):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(image))
    frames = {r["start"]: r for r in eh_frame_records(image)[1]}

    def read(addr, size):
        off, = elf.address_offsets(addr, size)
        return image[off:off+size]

    if not (PARENT <= SITE <= frames[PARENT]["end"] - 5):
        raise AssertionError()
    if not (list(parallel.md.disasm_lite(read(PARENT, SITE+5-PARENT), PARENT))[-1] == (SITE, 5, "call", hex(ROOT))):
        raise AssertionError()
    rels = {r["r_offset"]: r for s in (".rela.dyn", ".rela.plt")
            for r in elf.get_section_by_name(s).iter_relocations()}
    for slot, dest in SLOTS.items():
        rel = rels[slot]
        if not ((rel["r_info_type"], rel["r_info_sym"], rel["r_addend"]) == (8, 0, dest)):
            raise AssertionError()
    if not (read(par.RESUME, 6) == b"\xff\x25"+struct.pack("<i", 0x64ee178-par.RESUME-6)):
        raise AssertionError()
    resume = rels[0x64ee178]
    if not (resume["r_info_type"] == 7 and not resume["r_addend"]):
        raise AssertionError()
    if not (elf.get_section_by_name(".dynsym").get_symbol(resume["r_info_sym"]).name == "_Unwind_Resume"):
        raise AssertionError()
    code, row = inspect(a, frames, read)
    if not (inspect(b, frames, read) == (code, row)):
        raise AssertionError()
    doc = dict(target_sha256=base.SHA, records=[row], got=SLOTS)
    for filename, data in [("bodies.bin", code), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[3:]:
            (HERE/filename).write_bytes(data)
        if not ((HERE/filename).read_bytes() == data):
            raise AssertionError()
        print(filename, prior.sha(data))
    print(base.SHA, sys.version.split()[0], parallel.capstone.__version__, parallel.elftools.__version__)


if __name__ == "__main__":
    main()
