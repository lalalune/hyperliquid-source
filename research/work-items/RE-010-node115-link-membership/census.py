"""RE-010 #3924. LinkStakingUser membership before request, node #115."""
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

WINDOW_PREFIX = "node115-fp-ad-stake-member-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HARNESS = ROOT / "research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness"
FLAGS = ["--edition", "2021", "-O", "-Coverflow-checks=y", "-Ccodegen-units=16", "-Clto=thin",
         "-Csave-temps", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"]
TEXT = b"Staking user has no staked HYPE"
# Entry, literal, wrapper and handler with the respective direct call sites.
PATHS = {
    0x2c78640: ("central", 0x60ea56, 0x2c1d070, 0x2c1d52e, 0x2cf8e00, 0x2cf8eca),
    0x5611bd0: ("timed", 0x92a621, 0x54f56c0, 0x54f5eff, 0x58c07d0, 0x58c089a),
    0x5611a20: ("recording", 0x92a621, 0x552bfd0, 0x552c80f, 0x58c06e0, 0x58c07aa),
}
WITNESSES = {
    "central": ("8b4138894424300f1041280f29442420f3410f6f07f30f7f442434418b471089442444"
                "488d7c2450488d5424204c89f6e8", "66817c2450a201"),
    "upper": ("8b4138894424400f1041280f29442430488b442428f30f6f00f30f7f4424448b401089442454"
              "488dbc2480000000488d5424304c89fee8", "6681bc2480000000a201"),
    "handler": ("8b4638894424100f1046280f2904240f10020f114424148b421089442424488d7c24304889e24889cee8",
                "66817c2430a201"),
}
LITERAL = r"\.rodata\.\.Lanon\.[a-f0-9]{32}\.0"
FIELDS = [
    (0x62, 9, "memcmp", -4, 0x64dfb50),
    (0x104, 4, "_ZN5stake7compact6locate17h[a-f0-9]{16}E", -4, 0x4556850),
    (0x11a, 9, "_rjem_malloc", -4, 0x64df480),
    (0x126, 2, LITERAL, 11, None),
    (0x131, 2, LITERAL, -4, None),
    (0x16e, 9, "request", -4, 0x64e7f20),
    (0x190, 9, "_rjem_malloc", -4, 0x64df480),
    (0x1a5, 9, "_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error", -4, 0x64df498),
]


def extract(data, name, control):
    elf = ELFFile(io.BytesIO(data))
    rela = elf.get_section_by_name(".rela.text."+name)
    idx = rela["sh_info"]
    section = elf.get_section(idx)
    symbol, = elf.get_section_by_name(".symtab").get_symbol_by_name(name)
    size = 406 if control else 425
    require((symbol["st_info"]["type"], symbol["st_shndx"], symbol["st_value"], symbol["st_size"],
             section.name, section.data_size) == ("STT_FUNC", idx, 0, size, ".text."+name, size), "extent")
    body = section.data()
    fields = []
    for rel in rela.iter_relocations():
        sym = elf.get_section(rela["sh_link"]).get_symbol(rel["r_info_sym"])
        at = rel["r_offset"]
        require(body[at:at+4] == bytes(4) and sym["st_value"] == 0, "unplaced field")
        if rel["r_info_type"] == 2:
            ro = elf.get_section(sym["st_shndx"])
            require(sym["st_info"]["type"] == "STT_SECTION" and ro.data() == TEXT, "literal")
            role = ro.name
        else:
            require(sym["st_shndx"] == "SHN_UNDEF", "external")
            role = sym.name
        fields.append(dict(offset=at, width=4, kind=rel["r_info_type"], addend=rel["r_addend"], symbol=role))
    if control:
        require(len(fields) == 7 and sum(f["symbol"] == "_rjem_malloc" for f in fields) == 1, "shared miss")
    else:
        for f, (at, kind, role, addend, _) in zip(fields, FIELDS, strict=True):
            require((f["offset"], f["kind"], f["addend"]) == (at, kind, addend)
                    and re.fullmatch(role, f["symbol"]), "RELA")
        require(fields[3]["symbol"] == fields[4]["symbol"], "two loads")
    return body, fields, unwind.Object(data).frame(idx, 0)


def build(deps, control=False):
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        src = (HERE / "stake.rs").read_text(encoding="utf-8")
        if control:
            require(src.count("#[inline]") == 1, "control inline")
            src = src.replace("#[inline]", "")
        Path(folder, "stake.rs").write_text(src, encoding="utf-8")
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "--extern", f"tikv_jemallocator={lib}",
                        f"-Ldependency={deps}", "stake.rs"], cwd=folder, check=True)
        objects = [p.read_bytes() for p in Path(folder).glob("stake.stake.*.rcgu.o")]
    results = {}
    for name in ("central", "recording"):
        data, = [b for b in objects if ELFFile(io.BytesIO(b)).get_section_by_name(".text."+name)]
        results[name] = extract(data, name, control)
    return results


def extent(image, start, size):
    require(image.fdes[start]["end"] == start + size, "FDE")
    data = image.body(start, size)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    require(sum(n for _, n, _, _ in md.disasm_lite(data, start)) == size, "decode")
    return data


def bindings(image):
    refs = {}
    for slot, address, length in [(0x64df480, 0x6355830, 194), (0x64e7f20, 0x469fa60, 1069),
                                  (0x64df498, 0x141e264, 21), (None, 0x4556850, 509)]:
        if slot:
            require(image.slots[slot] == hex(address), "GOT")
        refs[hex(address)] = dict(slot=slot, end=address+length, sha256=digest(extent(image, address, length)))
    elf = ELFFile(io.BytesIO(image.data))
    table = elf.get_section_by_name(".rela.dyn")
    rel, = [r for r in table.iter_relocations() if r["r_offset"] == 0x64dfb50]
    require(rel["r_info_type"] == 6 and rel["r_addend"] == 0 and
            elf.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"]).name == "memcmp", "dynamic")
    refs["0x64dfb50"] = dict(symbol="memcmp", kind=6)
    return refs


def caller(image, start, size, site, shape, callee):
    data = extent(image, start, size)
    prefix, suffix = map(bytes.fromhex, WITNESSES[shape])
    begin = site+1-len(prefix)
    witness = data[begin-start:site+5+len(suffix)-start]
    expected = prefix+struct.pack("<i", callee-site-5)+suffix
    require(witness == expected, "pair stores, direct call and result")
    return dict(start=start, end=start+size, sha256=digest(data), site=site,
                witness_start=begin, witness_hex=witness.hex())


def check(start, built, target, message, frame):
    body, fields, compiled = built
    require(message == TEXT, "message")
    require(unwind.cause(compiled, frame) == "equal" and frame["lsda"] is None
            and frame["personality"] is None, "unwind")
    dests = [start+f["offset"]+4+struct.unpack_from("<i", target, f["offset"])[0] for f in fields]
    require(dests == [va or PATHS[start][1]+addend+4 for _, _, _, addend, va in FIELDS], "destinations")
    metrics = compare(body, target, fields)
    require(metrics["relocation_qualified"] and metrics["equal_non_relocation_bytes"] == 393, "text")
    return metrics, dests


def controls(start, built, target, message, frame, other):
    def flip(data, i):
        return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]

    cases = [(built, flip(target, i), message, frame) for i in range(len(target))]
    cases.extend((built, target, flip(message, i), frame) for i in range(len(message)))
    cases.append((built, target, message, dict(frame, cfa=flip(frame["cfa"], 3))))
    cases.append((other, target, message, frame))
    for args in cases:
        try:
            check(start, *args)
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
            label=f"LinkStakingUser {row['role']} membership gate {start:#x}",
            component="action-dispatch", target="node115", start=start, end=row["end"],
            target_body_sha256=row["target_body_sha256"],
            boundary_basis="Complete #115 FDE, wrapper and handler calls, Rust FUNC and CFI",
            source_kind="first-party clean-room rebuild", evidence=census,
            source=dict(path=bodies, encoding="binary", offset=row["source_offset"],
                        body_sha256=row["source_body_sha256"]),
            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


def replay_shape(doc):
    # Retain raw names in the archive. Only compiler suffixes may vary by checkout.
    for record in [*doc["records"], *doc["control"].values()]:
        for field in record["relocations"]:
            if re.fullmatch(LITERAL, field["symbol"]):
                field["symbol"] = "message"
            elif re.fullmatch(FIELDS[1][2], field["symbol"]):
                field["symbol"] = "stake::compact::locate"
    return doc


def main(write):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    image = unwind.load_target()
    require(digest(image.data) == SHA, "node identity")
    print("RE-010-node115-link-membership", "node115", SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    target_dir = work / "token-spec-deps"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j4",
                    "-p", "ad_val_ref", "--target-dir", str(target_dir)], cwd=HARNESS, check=True)
    deps = target_dir / "release/deps"
    builds = build(deps)
    require(builds == build(deps), "repeat build")
    controls_by_layout = {key: dict(source_hex=b.hex(), relocations=r, cfa=f["cfa"].hex())
                          for key, (b, r, f) in build(deps, True).items()}
    raw = builds["central"][0]+builds["recording"][0]
    refs = bindings(image)
    records = []
    for start, (role, literal, wrapper, site, handler, call) in PATHS.items():
        central = role == "central"
        callers = [caller(image, wrapper, 1306 if central else 2206, site,
                          "central" if central else "upper", start),
                   caller(image, handler, 232, call, "handler", start)]
        name = "recording" if role == "recording" else "central"
        built = builds[name]
        other = builds["central" if name == "recording" else "recording"]
        body, fields, _ = built
        target = extent(image, start, 425)
        at = image._offset(".rodata", literal)
        message = image.data[at:at+31]
        frame = image.frame(start)
        metrics, dests = check(start, built, target, message, frame)
        n = controls(start, built, target, message, frame, other)
        print(role, hex(site), hex(call), hex(start), [hex(d) for d in dests])
        print(metrics, "equal frame, rejected", n, "controls, without inline 406 bytes")
        records.append(dict(role=role, start=start, end=start+425, source_offset=425 if name=="recording" else 0,
                            symbol=name, source_body_sha256=digest(body), target_hex=target.hex(),
                            target_body_sha256=digest(target), relocations=fields, callers=callers,
                            message_hex=message.hex(), literal=literal, destinations=dests, comparison=metrics,
                            fde=frame["fde"], cfa=frame["cfa"].hex(), cie=frame["cie"].hex(),
                            lsda=frame["lsda"], personality=frame["personality"]))
    doc = dict(node_sha256=SHA, flags=FLAGS, bindings=refs, records=records, control=controls_by_layout)
    bodies, census = HERE / "bodies.bin", HERE / "census.json"
    if write:
        bodies.write_bytes(raw)
        census.write_text(json.dumps(doc, indent=2)+"\n", encoding="utf-8")
    require(bodies.read_bytes() == raw, "compiler bodies")
    require(replay_shape(json.loads(census.read_bytes())) == replay_shape(json.loads(json.dumps(doc))), "archive")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
