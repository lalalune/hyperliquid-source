"""RE-010 #3924. Two private SpotDeploy token-spec guards in node #115."""
import argparse
import io
import json
from pathlib import Path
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

WINDOW_PREFIX = "node115-fp-ad-token-spec-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HARNESS = HERE.parent / "RE-010-node115-action-dispatch-logic-byte-matches/harness"
FLAGS = ["--edition=2021", "--crate-name", "token_spec", "--crate-type=lib", "--emit=obj",
         "-Copt-level=3", "-Ccodegen-units=1", "-Coverflow-checks=yes",
         "-Cllvm-args=--combiner-global-alias-analysis"]
TEXT = b"must have szDecimals <= weiDecimals <= 10"
# field offset, x86-64 RELA kind, object role, linked reference
FIELDS = [(35, 9, "check_name", 0x64e4e58), (79, 2, ".rodata.", 0x7bc5fe),
          (296, 9, "_rjem_sdallocx", 0x64df4a0), (360, 9, "_rjem_sdallocx", 0x64df4a0),
          (368, 4, "_Unwind_Resume", 0x63f0a50)]
CALLERS = {0x25d5bb0: [(0x2948700, 2759, 0x2948828)],
           0x50bb890: [(0x5439240, 2864, 0x54393d1), (0x5439d70, 2864, 0x5439f01)]}


def build(deps, control=False):
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        folder = Path(tmp)
        (folder / "spec.rs").write_bytes((HERE / "spec.rs").read_bytes())
        subprocess.run(["rustc", "+1.95.0", *(FLAGS[:-1] if control else FLAGS),
                        "-L", f"dependency={deps}", "--extern", f"tikv_jemallocator={lib}",
                        "spec.rs", "-o", "spec.o"], cwd=folder, check=True)
        data = (folder / "spec.o").read_bytes()
    elf = ELFFile(io.BytesIO(data))
    rela = elf.get_section_by_name(".rela.text.validate")
    idx = rela["sh_info"]
    section = elf.get_section(idx)
    symbol, = elf.get_section_by_name(".symtab").get_symbol_by_name("validate")
    require((symbol["st_info"]["type"], symbol["st_shndx"], symbol["st_value"], symbol["st_size"],
             section.name, section.data_size) == ("STT_FUNC", idx, 0, 372, ".text.validate", 372), "extent")
    body = section.data()
    fields = []
    for rel, (off, kind, role, _) in zip(rela.iter_relocations(), FIELDS, strict=True):
        sym = elf.get_section(rela["sh_link"]).get_symbol(rel["r_info_sym"])
        require((rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (off, kind, -4)
                and body[off:off+4] == bytes(4) and sym["st_value"] == 0, "RELA")
        if kind == 2:
            ro = elf.get_section(sym["st_shndx"])
            require(ro.name.startswith(role) and ro.data() == TEXT, "object literal")
            name = ro.name
        else:
            require(sym.name == role and sym["st_shndx"] == "SHN_UNDEF", "external")
            name = sym.name
        fields.append(dict(offset=off, width=4, kind=kind, addend=-4, symbol=name))
    return body, fields, unwind.Object(data).frame(idx, 0)


def extent(image, start, size):
    require(image.fdes[start]["end"] == start + size, "FDE")
    data = image.body(start, size)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    require(sum(n for _, n, _, _ in md.disasm_lite(data, start)) == size, "decode")
    return data


def destination(data, va, field):
    return va + field + 4 + struct.unpack_from("<i", data, field)[0]


def bindings(image):
    require(image.slots[0x64e4e58] == "0x4308890" and image.slots[0x64df4a0] == "0x635de30", "GOT")
    name = extent(image, 0x4308890, 543)
    free = extent(image, 0x635de30, 165)
    require(name.startswith(bytes.fromhex("554156534c8b4610498d48f966b8fb00")), "name length and tag")
    at = image._offset(".plt", 0x63f0a50)
    stub = image.data[at:at+6]
    require(stub[:2] == b"\xff\x25" and destination(stub, 0x63f0a50, 2) == 0x64ee178, "PLT")
    elf = ELFFile(io.BytesIO(image.data))
    table = elf.get_section_by_name(".rela.plt")
    slot, = [r for r in table.iter_relocations() if r["r_offset"] == 0x64ee178]
    require(slot["r_info_type"] == 7 and slot["r_addend"] == 0 and
            elf.get_section(table["sh_link"]).get_symbol(slot["r_info_sym"]).name == "_Unwind_Resume", "resume")
    return dict(name=digest(name), deallocation=digest(free), resume=stub.hex())


def check(start, built, target, callers, message, frame):
    body, fields, compiled = built
    require(message == TEXT, "message")
    for data, (parent, _, site) in zip(callers, CALLERS[start], strict=True):
        off = site-parent
        require(data[off-8:off+1].hex() == "488d7c24204c89eee8" and
                destination(data, parent, off+1) == start, "caller")
        require(data[off+5:off+31].hex() ==
                "0fb74424203da20100000f853f0600000f104424280f104c2438", "caller success")
    require(unwind.cause(compiled, frame) == "equal" and
            frame["sites"] == [(28, 11, 341, 0), (39, 333, 0, 0)], "frame")
    dests = [destination(target, start, f["offset"]) for f in fields]
    require(dests == [f[-1] for f in FIELDS], "destinations")
    metrics = compare(body, target, fields)
    require(metrics["relocation_qualified"] and metrics["equal_non_relocation_bytes"] == 352, "text")
    return metrics, dests


def flip(data, i):
    return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]


def controls(start, built, target, callers, message, frame):
    cases = [(flip(target, i), callers, message, frame) for i in range(372)]
    for j, (parent, _, site) in enumerate(CALLERS[start]):
        for offset in (1, 11):
            bad = list(callers)
            bad[j] = flip(bad[j], site-parent+offset)
            cases.append((target, bad, message, frame))
    cases.append((target, callers, flip(message, 0), frame))
    for key in ("cfa", "lsda"):
        cases.append((target, callers, message, dict(frame, **{key: flip(frame[key], 5)})))
    for args in cases:
        try:
            check(start, built, *args)
        except ValueError:
            continue
        raise ValueError("accepted mutation")
    return len(cases)


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    bodies, census = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, row in enumerate(records):
        start = row["start"]
        windows.append(dict(
            id=WINDOW_PREFIX + format(start, "x"), label=f"SpotDeploy token specification guard {start:#x}",
            component="action-dispatch", target="node115", start=start, end=row["end"],
            target_body_sha256=row["target_body_sha256"],
            boundary_basis="Complete #115 FDE, SpotDeploy callers, Rust FUNC and CFI/LSDA",
            source_kind="first-party clean-room rebuild", evidence=census,
            source=dict(path=bodies, encoding="binary", offset=0, body_sha256=row["source_body_sha256"]),
            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


def main(write):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    image = unwind.load_target()
    require(digest(image.data) == SHA, "node identity")
    print(HERE.name, "node115", SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    target_dir = work / "token-spec-deps"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j4",
                    "-p", "ad_val_ref", "--target-dir", str(target_dir)], cwd=HARNESS, check=True)
    deps = target_dir / "release/deps"
    built = build(deps)
    require(built == build(deps), "repeat build")
    body, fields, _ = built
    control, rel, _ = build(deps, True)
    at = image._offset(".rodata", 0x7bc5fe)
    records = []
    refs = bindings(image)
    for start, sites in CALLERS.items():
        target = extent(image, start, 372)
        callers = [extent(image, a, n) for a, n, _ in sites]
        frame = image.frame(start)
        inputs = target, callers, image.data[at:at+len(TEXT)], frame
        metrics, dests = check(start, built, *inputs)
        n = controls(start, built, *inputs)
        baseline = compare(control, target, rel)
        diff = baseline["non_relocation_difference_offsets"]
        require(len(diff) == 50 and min(diff) == 226 and max(diff) < 280, "copy order")
        print(hex(start), [hex(site) for _, _, site in sites], [hex(d) for d in dests])
        print(metrics, "equal frame, rejected", n, "mutations, control 50 differing non-field bytes")
        records.append(dict(start=start, end=start+372, callers=sites, source_offset=0, source_body_sha256=digest(body),
                            target_hex=target.hex(), target_body_sha256=digest(target), relocations=fields,
                            destinations=dests, comparison=metrics, fde=frame["fde"], cfa=frame["cfa"].hex(),
                            cie=frame["cie"].hex(), lsda=frame["lsda"].hex(), sites=frame["sites"],
                            control=dict(source_hex=control.hex(), relocations=rel, comparison=baseline)))
    doc = dict(node_sha256=SHA, flags=FLAGS, bindings=refs, records=records)
    for path, data in [(HERE / "bodies.bin", body),
                       (HERE / "census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, "archive " + path.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
