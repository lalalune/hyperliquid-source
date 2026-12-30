"""RE-010 #3924. Compare the SpotDeploy optional string paths in Linux node #115."""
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

WINDOW_PREFIX = "node115-fp-ad-spot-optional-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HARNESS = HERE.parent / "RE-010-node115-action-dispatch-logic-byte-matches/harness"
FLAGS = ["--edition", "2021", "-O", "-Coverflow-checks=y", "-Ccodegen-units=16", "-Clto=thin",
         "-Csave-temps", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"]
TEXT = b"must have szDecimals <= weiDecimals <= 10"
# Role, parent, extent, call, continuation, extent
PATHS = {
    0x2c56db0: ("central", 0x2948700, 2759, 0x2948c99, 0x2c51f20, 1364),
    0x55cb700: ("recording", 0x5439240, 2864, 0x5439842, 0x55c1f80, 1413),
    0x55cb9e0: ("timed", 0x5439d70, 2864, 0x543a372, 0x55c19f0, 1413),
}
FIELDS = [
    (0x71, 9, "_rjem_malloc", 0x64df480),
    (0x8c, 9, "memcpy", 0x64df508),
    (0xca, 9, "check_name", 0x64e4e58),
    (0xfa, 2, r"anon\.[a-f0-9]{32}\.0\.llvm\.\d+", 0x7bc5fe),
    (0x19f, 9, "_rjem_sdallocx", 0x64df4a0),
    (0x275, 4, "_ZN4spot6submit6submit17h[a-f0-9]{16}E", None),
    (0x29e, 9, "_rjem_sdallocx", 0x64df4a0),
    (0x2b1, 9, "_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error", 0x64df498),
    (0x2c7, 9, "_rjem_sdallocx", 0x64df4a0),
    (0x2cf, 4, "_Unwind_Resume", 0x63f0a50),
]


def build(deps, control=False):
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        src = (HERE / "spot.rs").read_text(encoding="utf-8")
        if control:
            src = src.replace("label.as_deref().map", "label.map")
            require("let label = label.map" in src, "control source")
        Path(folder, "spot.rs").write_text(src, encoding="utf-8")
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "--extern", f"tikv_jemallocator={lib}",
                        f"-Ldependency={deps}", "spot.rs"], cwd=folder, check=True)
        objects = [p.read_bytes() for p in Path(folder).glob("spot.spot.*.rcgu.o")]
    data, = [b for b in objects if ELFFile(io.BytesIO(b)).get_section_by_name(".text.deploy")]
    elf = ELFFile(io.BytesIO(data))
    rela = elf.get_section_by_name(".rela.text.deploy")
    idx = rela["sh_info"]
    section = elf.get_section(idx)
    symbol, = elf.get_section_by_name(".symtab").get_symbol_by_name("deploy")
    require((symbol["st_info"]["type"], symbol["st_shndx"], symbol["st_value"], symbol["st_size"],
             section.name, section.data_size) == ("STT_FUNC", idx, 0, 723, ".text.deploy", 723), "extent")
    body = section.data()
    fields = []
    for rel, (off, kind, role, _) in zip(rela.iter_relocations(), FIELDS, strict=True):
        sym = elf.get_section(rela["sh_link"]).get_symbol(rel["r_info_sym"])
        require((rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (off, kind, -4)
                and body[off:off+4] == bytes(4) and sym["st_value"] == 0
                and re.fullmatch(role, sym.name), f"RELA {off:#x} {sym.name}")
        if kind == 2:
            ro = elf.get_section(sym["st_shndx"])
            require(sym["st_size"] == len(TEXT) and ro.data() == TEXT, "compiler literal")
        else:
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
    for slot, address, length in [(0x64df480, 0x6355830, 194), (0x64e4e58, 0x4308890, 543),
                                  (0x64df4a0, 0x635de30, 165), (0x64df498, 0x141e264, 21)]:
        require(image.slots[slot] == hex(address), "GOT")
        refs[hex(slot)] = dict(start=address, end=address+length, sha256=digest(extent(image, address, length)))
    at = image._offset(".plt", 0x63f0a50)
    stub = image.data[at:at+6]
    require(stub[:2] == b"\xff\x25" and destination(stub, 0x63f0a50, 2) == 0x64ee178, "PLT")
    elf = ELFFile(io.BytesIO(image.data))
    for section, va, kind, name in [(".rela.dyn", 0x64df508, 6, "memcpy"),
                                    (".rela.plt", 0x64ee178, 7, "_Unwind_Resume")]:
        table = elf.get_section_by_name(section)
        slot, = [r for r in table.iter_relocations() if r["r_offset"] == va]
        require(slot["r_info_type"] == kind and slot["r_addend"] == 0 and
                elf.get_section(table["sh_link"]).get_symbol(slot["r_info_sym"]).name == name, "dynamic")
        refs[hex(va)] = dict(symbol=name, kind=kind)
    return dict(slots=refs, resume_stub=stub.hex())


def check(start, built, target, caller, message, frame):
    body, fields, compiled = built
    _, _, _, site, next_va, _ = PATHS[start]
    require(message == TEXT, "message")
    require(caller[:39].hex() == "498d4c24084d8b442440498d4424284531c94d396c24284c0f45c8488d7c24204c89f64c89fae8"
            and destination(caller, site-38, 39) == start, "input and call")
    require(caller[43:].hex() == "0fb74424203da20100007511488b442428c6030848894308", "result")
    require(unwind.cause(compiled, frame) == "equal" and
            frame["sites"] == [(0, 187, 0, 0), (187, 19, 693, 0), (206, 517, 0, 0)], "unwind")
    dests = [destination(target, start, f["offset"]) for f in fields]
    require(dests == [va or next_va for _, _, _, va in FIELDS], "destinations")
    metrics = compare(body, target, fields)
    require(metrics["relocation_qualified"] and metrics["equal_non_relocation_bytes"] == 683, "text")
    return metrics, dests


def flip(data, i):
    return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]


def controls(start, built, target, caller, message, frame):
    inputs = [target, caller, message, frame]
    cases = []
    for pos, data in enumerate(inputs[:3]):
        for i in range(len(data)):
            bad = inputs.copy()
            bad[pos] = flip(data, i)
            cases.append(bad)
    for key in ("cfa", "lsda"):
        cases.append([target, caller, message, dict(frame, **{key: flip(frame[key], 5)})])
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
            label=f"SpotDeploy {row['role']} optional string and token guard {start:#x}",
            component="action-dispatch", target="node115", start=start, end=row["end"],
            target_body_sha256=row["target_body_sha256"],
            boundary_basis="Complete #115 FDE, SpotDeploy caller, Rust FUNC and CFI/LSDA",
            source_kind="first-party clean-room rebuild", evidence=census,
            source=dict(path=bodies, encoding="binary", offset=0, body_sha256=row["source_body_sha256"]),
            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


def replay_shape(doc):
    # LLVM's identifier for the anonymous object and the monomorph hash can
    # depend on the checkout. Keep full names in the original capture.
    for fields in (doc["control"]["relocations"], *(r["relocations"] for r in doc["records"])):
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
    built = build(deps)
    require(built == build(deps), "repeat build")
    body, fields, compiled = built
    control, rel, alt_frame = build(deps, True)
    require(compiled == alt_frame and control[38:40] == b"\x64\x76" and body[38:40] == b"\x65\x72",
            "length comparison control")
    at = image._offset(".rodata", 0x7bc5fe)
    message = image.data[at:at+len(TEXT)]
    records = []
    refs = bindings(image)
    for start, (role, parent, length, site, next_va, size) in PATHS.items():
        target = extent(image, start, 723)
        source = extent(image, parent, length)
        caller = source[site-parent-38:site-parent+29]
        continuation = extent(image, next_va, size)
        frame = image.frame(start)
        inputs = target, caller, message, frame
        metrics, dests = check(start, built, *inputs)
        n = controls(start, built, *inputs)
        baseline = compare(control, target, rel)
        require(baseline["non_relocation_difference_offsets"] == [38, 39], "control")
        print(role, hex(site), hex(start), [hex(d) for d in dests])
        print(metrics, "equal frame, rejected", n, "mutations, control differs at 38 and 39")
        records.append(dict(role=role, start=start, end=start+723, source_offset=0,
                            source_body_sha256=digest(body), target_hex=target.hex(),
                            target_body_sha256=digest(target), relocations=fields,
                            caller=dict(start=parent, end=parent+length, sha256=digest(source),
                                        site=site, witness_hex=caller.hex()),
                            continuation=dict(start=next_va, end=next_va+size, sha256=digest(continuation)),
                            destinations=dests, comparison=metrics, fde=frame["fde"], cfa=frame["cfa"].hex(),
                            cie=frame["cie"].hex(), lsda=frame["lsda"].hex(), sites=frame["sites"],
                            personality=frame["personality"], control_comparison=baseline))
    doc = dict(node_sha256=SHA, flags=FLAGS, bindings=refs, message_hex=message.hex(), records=records,
               control=dict(source_hex=control.hex(), relocations=rel))
    bodies, census = HERE / "bodies.bin", HERE / "census.json"
    if write:
        bodies.write_bytes(body)
        census.write_text(json.dumps(doc, indent=2)+"\n", encoding="utf-8")
    require(bodies.read_bytes() == body, "compiler body")
    require(replay_shape(json.loads(census.read_bytes())) == replay_shape(json.loads(json.dumps(doc))), "archive")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
