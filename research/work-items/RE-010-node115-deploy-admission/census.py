"""RE-010 #3924. SpotDeploy admission and limit, node #115."""
import argparse
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
import unwind_compare_115 as unwind

WINDOW_PREFIX = "node115-fp-ad-deploy-admission-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FLAGS = ["--edition", "2021", "-O", "-Coverflow-checks=y", "-Ccodegen-units=16",
         "-Clto=thin", "-Csave-temps", "--emit=obj"]
CASES = [
    (0x2c4e2c0, 648, ["--cfg", "central"], [(0x2c51f20, 1364, 0x2c51fc8)]),
    (0x55ba3c0, 652, [], [(0x55c19f0, 1413, 0x55c1a9a), (0x55c1f80, 1413, 0x55c202a)]),
]
ROLES = ["price", "check", "price"]
REFERENCES = {"price": (0x64e6ac8, 0x3be5790, 617), "check": (0x64e64a0, 0x3bf4fa0, 378)}


def build(flags, strict=False):
    src = (HERE / "admission.rs").read_text(encoding="utf-8")
    if strict:
        require(src.count("amount > max") == 1, "control")
        src = src.replace("amount > max", "amount >= max")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        Path(folder, "admission.rs").write_text(src, encoding="utf-8")
        subprocess.run(["rustc", "+1.95.0", *FLAGS, *flags, "admission.rs"], cwd=folder, check=True)
        objects = [p.read_bytes() for p in Path(folder).glob("admission.admission.*.rcgu.o")]
    matches = []
    for data in objects:
        elf = ELFFile(io.BytesIO(data))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if re.fullmatch("_ZN9admission5guard17h[0-9a-f]{16}E", sym.name) and sym["st_info"]["type"] == "STT_FUNC":
                idx = sym["st_shndx"]
                section = elf.get_section(idx)
                require(sym["st_value"] == 0 and sym["st_size"] == section.data_size
                        and section.name == ".text."+sym.name, "section")
                body = section.data()
                rela = elf.get_section_by_name(".rela"+section.name)
                require(rela["sh_info"] == idx, "RELA section")
                fields = []
                for r, name in zip(rela.iter_relocations(), ROLES, strict=True):
                    ref = elf.get_section(rela["sh_link"]).get_symbol(r["r_info_sym"])
                    off = r["r_offset"]
                    require((ref.name, ref["st_shndx"], r["r_info_type"], r["r_addend"]) ==
                            (name, "SHN_UNDEF", 9, -4), "GOTPCREL")
                    require(body[off-2:off+4] == b"\xff\x15"+bytes(4), "unplaced call")
                    fields.append(dict(offset=off, width=4, kind=9, symbol=name, addend=-4))
                matches.append((body, fields, unwind.Object(data).frame(idx, 0), sym.name))
    result, = matches
    return result


def extent(image, start, size):
    require(image.fdes[start]["end"] == start + size, "FDE")
    data = image.body(start, size)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    require(sum(n for _, n, _, _ in md.disasm_lite(data, start)) == size, "decode")
    return data


def callers(image, sites, start):
    refs = []
    for parent, size, call in sites:
        body = extent(image, parent, size)
        off = call-parent
        require(body[off] == 0xe8 and call+5+struct.unpack_from("<i", body, off+1)[0] == start, "caller")
        refs.append(dict(parent=parent, end=parent+size, call=call, sha256=digest(body),
                         witness_hex=body[off-16:off+21].hex()))
    return refs


def check(start, built, target, frame):
    body, fields, compiled, _ = built
    require(len(body) == len(target), "extent")
    require(unwind.cause(compiled, frame) == "equal" and frame["lsda"] is None
            and frame["personality"] is None, "unwind")
    for f, off in zip(fields, [0xb1, 0x100, 0x155], strict=True):
        require(f["offset"] == off and start+off+4+struct.unpack_from("<i", target, off)[0] ==
                REFERENCES[f["symbol"]][0], "call target")
    metrics = compare(body, target, fields)
    require(metrics["relocation_qualified"] and metrics["equal_non_relocation_bytes"] == len(body)-12, "text")
    return metrics


def controls(start, built, target, frame, other):
    def flip(b, i):
        return b[:i]+bytes([b[i] ^ 1])+b[i+1:]

    cases = [(built, flip(target, i), frame) for i in range(len(target))]
    cases.extend([(built, target, dict(frame, cfa=flip(frame["cfa"], 2))), (other, target, frame)])
    for args in cases:
        try:
            check(start, *args)
        except ValueError:
            continue
        raise ValueError("accepted corruption")
    return len(cases)


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    bodies, census = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, row in enumerate(records):
        start = row["start"]
        windows.append(dict(
            id=WINDOW_PREFIX+format(start, "x"), label=f"SpotDeploy optional admission and limit {start:#x}",
            component="action-dispatch", target="node115", start=start, end=row["end"],
            target_body_sha256=row["target_body_sha256"],
            boundary_basis="Complete #115 FDE, direct caller, Rust FUNC and CFI",
            source_kind="first-party clean-room rebuild", evidence=census,
            source=dict(path=bodies, encoding="binary", offset=row["source_offset"],
                        body_sha256=row["source_body_sha256"]),
            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


def main(write):
    (ROOT / "work").mkdir(exist_ok=True)
    image = unwind.load_target()
    require(digest(image.data) == SHA, "node identity")
    print("RE-010-node115-deploy-admission", "node115", SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    refs = {}
    for name, (slot, va, size) in REFERENCES.items():
        require(image.slots[slot] == hex(va), "slot")
        refs[name] = dict(slot=slot, start=va, end=va+size, sha256=digest(extent(image, va, size)))
    builds = [build(flags) for _, _, flags, _ in CASES]
    records, archive = [], b""
    for i, (start, size, flags, sites) in enumerate(CASES):
        built = builds[i]
        require(built == build(flags), "repeat build")
        body, fields, _, symbol = built
        target, frame = extent(image, start, size), image.frame(start)
        metrics = check(start, built, target, frame)
        n = controls(start, built, target, frame, builds[1-i])
        alt, rel, _, _ = build(flags, True)
        negative = compare(alt, target, rel)
        diff = negative["non_relocation_difference_offsets"]
        require(diff == [412] and len(alt) == size, "exclusive limit")
        records.append(dict(start=start, end=start+size, flags=flags, symbol=symbol,
                            source_offset=len(archive), source_body_sha256=digest(body),
                            target_hex=target.hex(), target_body_sha256=digest(target), relocations=fields,
                            callers=callers(image, sites, start), comparison=metrics,
                            fde=frame["fde"], cfa=frame["cfa"].hex(), cie=frame["cie"].hex(),
                            lsda=frame["lsda"], personality=frame["personality"],
                            control=dict(source_hex=alt.hex(), relocations=rel, comparison=negative)))
        archive += body
        print(hex(start), metrics, "equal frame, rejected", n, "mutations, exclusive limit differs at", diff)
    doc = dict(node_sha256=SHA, flags=FLAGS, bindings=refs, records=records)
    bodies, census = HERE / "bodies.bin", HERE / "census.json"
    if write:
        bodies.write_bytes(archive)
        census.write_text(json.dumps(doc, indent=2)+"\n", encoding="utf-8")
    require(bodies.read_bytes() == archive and json.loads(census.read_bytes()) == doc, "archive")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
