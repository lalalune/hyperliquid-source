"""RE-010 #3924. Compare the HIP-3 transfer processors in Linux node #115."""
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

WINDOW_PREFIX = "node115-fp-ad-hip3-processors-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HARNESS = HERE.parent / "RE-010-node115-action-dispatch-logic-byte-matches/harness"
FLAGS = ["--edition", "2021", "-O", "-Coverflow-checks=y", "-Ccodegen-units=16", "-Clto=thin",
         "-Csave-temps", "--emit=obj", "-Cllvm-args=--likely-branch-weight=51",
         "-Cllvm-args=--unlikely-branch-weight=49"]
# Role, parent, extent, call, continuation, extent
PATHS = {
    0x2c675a0: ("central", 0x285e370, 267, 0x285e3ff, 0x2c3adf0, 1663),
    0x55e7850: ("recording", 0x5349c80, 267, 0x5349d0f, 0x558c4f0, 1938),
    0x55e7a80: ("timed", 0x5349b70, 267, 0x5349bff, 0x558e680, 1938),
}
FIELDS = [
    (0x3a, 9, "_rjem_sdallocx", 0x64df4a0),
    (0xa0, 9, "_rjem_sdallocx", 0x64df4a0),
    (0xe4, 9, "lookup", 0x64e6a68),
    (0x18c, 4, "_ZN8transfer6submit3run17h[a-f0-9]{16}E", None),
    (0x21a, 9, "_rjem_sdallocx", 0x64df4a0),
    (0x222, 4, "_Unwind_Resume", 0x63f0a50),
]


def build(deps, recording, control=False):
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        src = (HERE / "transfer.rs").read_text(encoding="utf-8")
        if control:
            require(src.count("name.len() < 101") == 1, "control source")
            src = src.replace("name.len() < 101", "name.len() < 100")
        cfg = ["--cfg", "recording"] if recording else []
        Path(folder, "transfer.rs").write_text(src, encoding="utf-8")
        subprocess.run(["rustc", "+1.95.0", *FLAGS, *cfg, "--extern", f"tikv_jemallocator={lib}",
                        f"-Ldependency={deps}", "transfer.rs"], cwd=folder, check=True)
        objects = [p.read_bytes() for p in Path(folder).glob("transfer.transfer.*.rcgu.o")]
    data, = [b for b in objects if ELFFile(io.BytesIO(b)).get_section_by_name(".text.transfer")]
    elf = ELFFile(io.BytesIO(data))
    rela = elf.get_section_by_name(".rela.text.transfer")
    idx = rela["sh_info"]
    section = elf.get_section(idx)
    symbol, = elf.get_section_by_name(".symtab").get_symbol_by_name("transfer")
    require((symbol["st_info"]["type"], symbol["st_shndx"], symbol["st_value"], symbol["st_size"],
             section.name, section.data_size) == ("STT_FUNC", idx, 0, 550, ".text.transfer", 550), "extent")
    body = section.data()
    fields = []
    for rel, (off, kind, role, _) in zip(rela.iter_relocations(), FIELDS, strict=True):
        sym = elf.get_section(rela["sh_link"]).get_symbol(rel["r_info_sym"])
        require((rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (off, kind, -4)
                and body[off:off+4] == bytes(4) and sym["st_value"] == 0
                and re.fullmatch(role, sym.name), f"RELA {off:#x} {sym.name}")
        require(sym["st_shndx"] == "SHN_UNDEF", "external")
        fields.append(dict(offset=off, width=4, kind=kind, addend=-4, symbol=sym.name))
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
    refs = {}
    for slot, address, length in [(0x64e6a68, 0x446af70, 254), (0x64df4a0, 0x635de30, 165)]:
        require(image.slots[slot] == hex(address), "GOT")
        refs[hex(slot)] = dict(start=address, end=address+length, sha256=digest(extent(image, address, length)))
    at = image._offset(".plt", 0x63f0a50)
    stub = image.data[at:at+6]
    require(stub[:2] == b"\xff\x25" and destination(stub, 0x63f0a50, 2) == 0x64ee178, "PLT")
    elf = ELFFile(io.BytesIO(image.data))
    table = elf.get_section_by_name(".rela.plt")
    slot, = [r for r in table.iter_relocations() if r["r_offset"] == 0x64ee178]
    require(slot["r_info_type"] == 7 and slot["r_addend"] == 0 and
            elf.get_section(table["sh_link"]).get_symbol(slot["r_info_sym"]).name == "_Unwind_Resume", "dynamic")
    refs["0x64ee178"] = dict(symbol="_Unwind_Resume", kind=7)
    return dict(slots=refs, resume_stub=stub.hex())


def check(start, built, target, caller, frame):
    body, fields, compiled = built
    _, _, _, site, next_va, _ = PATHS[start]
    require(caller[:19].hex() == "20884c2428488d7c2430488d4c24084c89c6e8"
            and destination(caller, site-18, 19) == start, "input and call")
    require(caller[23:].hex() == "b00e66817c2430a20174470f28842490", "result")
    require(unwind.cause(compiled, frame) == "equal" and
            frame["sites"] == [(215, 17, 515, 0), (232, 318, 0, 0)], "unwind")
    dests = [destination(target, start, f["offset"]) for f in fields]
    require(dests == [va or next_va for _, _, _, va in FIELDS], "destinations")
    metrics = compare(body, target, fields)
    require(metrics["relocation_qualified"] and metrics["equal_non_relocation_bytes"] == 526, "text")
    return metrics, dests


def flip(data, i):
    return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]


def controls(start, built, target, caller, frame):
    inputs = [target, caller, frame]
    cases = []
    for pos, data in enumerate(inputs[:2]):
        for i in range(len(data)):
            bad = inputs.copy()
            bad[pos] = flip(data, i)
            cases.append(bad)
    for key in ("cfa", "lsda"):
        cases.append([target, caller, dict(frame, **{key: flip(frame[key], 5)})])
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
            id=WINDOW_PREFIX + format(start, "x"),
            label=f"HIP-3 liquidator transfer {row['role']} processor {start:#x}",
            component="action-dispatch", target="node115", start=start, end=row["end"],
            target_body_sha256=row["target_body_sha256"],
            boundary_basis="Complete #115 FDE, arm 82 caller, Rust FUNC and CFI/LSDA",
            source_kind="first-party clean-room rebuild", evidence=census,
            source=dict(path=bodies, encoding="binary", offset=row["source_offset"], body_sha256=row["source_body_sha256"]),
            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


def replay_shape(doc):
    # Preserve the original names, allowing a different monomorph hash on replay.
    for fields in [r["relocations"] for r in doc["records"]] + [c["relocations"] for c in doc["controls"]]:
        for field, (_, _, role, _) in zip(fields, FIELDS, strict=True):
            require(re.fullmatch(role, field["symbol"]), "symbol")
            field["symbol"] = role
    return doc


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
    records, controls_data, builds = [], [], {}
    blob = b""
    refs = bindings(image)
    for recording in (False, True):
        built = build(deps, recording)
        require(built == build(deps, recording), "repeat build")
        body, fields, compiled = built
        control, rel, alt_frame = build(deps, recording, True)
        require(compiled == alt_frame and control[39] == 100 and body[39] == 101, "control")
        controls_data.append(dict(recording=recording, source_hex=control.hex(), relocations=rel))
        builds[recording] = (len(blob), built, control, rel)
        blob += body
    require([i for i in range(550) if blob[i] != blob[i+550]] == [211, 212], "state displacement")
    for start, (role, parent, length, site, next_va, size) in PATHS.items():
        recording = role == "recording"
        offset, built, control, rel = builds[recording]
        body, fields, compiled = built
        target = extent(image, start, 550)
        source = extent(image, parent, length)
        caller = source[site-parent-18:site-parent+21]
        continuation = extent(image, next_va, size)
        frame = image.frame(start)
        inputs = target, caller, frame
        metrics, dests = check(start, built, *inputs)
        n = controls(start, built, *inputs)
        baseline = compare(control, target, rel)
        require(baseline["non_relocation_difference_offsets"] == [39], "control")
        print(role, hex(site), hex(start), [hex(d) for d in dests])
        print(metrics, "equal frame, rejected", n, "mutations, control differs at 39")
        records.append(dict(role=role, start=start, end=start+550, source_offset=offset,
                            source_body_sha256=digest(body), target_hex=target.hex(),
                            target_body_sha256=digest(target), relocations=fields,
                            caller=dict(start=parent, end=parent+length, sha256=digest(source),
                                        site=site, witness_hex=caller.hex()),
                            continuation=dict(start=next_va, end=next_va+size, sha256=digest(continuation)),
                            destinations=dests, comparison=metrics, fde=frame["fde"], cfa=frame["cfa"].hex(),
                            cie=frame["cie"].hex(), lsda=frame["lsda"].hex(), sites=frame["sites"],
                            personality=frame["personality"], control_comparison=baseline))
    doc = dict(node_sha256=SHA, flags=FLAGS, bindings=refs, records=records, controls=controls_data)
    bodies, census = HERE / "bodies.bin", HERE / "census.json"
    if write:
        bodies.write_bytes(blob)
        census.write_text(json.dumps(doc, indent=2)+"\n", encoding="utf-8")
    require(bodies.read_bytes() == blob, "compiler body")
    require(replay_shape(json.loads(census.read_bytes())) == replay_shape(json.loads(json.dumps(doc))), "archive")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
