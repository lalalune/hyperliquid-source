"""RE-010 #3924. LinkStakingUser request core, node #115."""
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

WINDOW_PREFIX = "node115-fp-ad-link-request-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HARNESS = ROOT / "research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness"
FLAGS = ["--edition", "2021", "-O", "-Coverflow-checks=y", "-Ccodegen-units=16", "-Clto=thin",
         "-Csave-temps", "--emit=obj"]
START = 0x469fa60
MESSAGES = {
    0x7db3f4: b"Cannot link a staking user to itself",
    0x7db443: b"Trading user already has a link established",
    0x7db418: b"Staking user already has a link established",
}
# Relocation kind, compiler symbol pattern, target VA of symbol
REFERENCES = {
    "cmp": (9, "memcmp", 0x64dfb50),
    "alloc": (9, "_rjem_malloc", 0x64df480),
    "oom": (9, "_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error", 0x64df498),
    "locate": (4, "_ZN9core_link7compact6locate17h[a-f0-9]{16}E", 0x4559130),
    "write": (4, "_ZN9core_link7compact5write17h[a-f0-9]{16}E", 0x3ce1080),
}
for name, va in zip(("same", "trading", "staking"), MESSAGES, strict=True):
    REFERENCES[name] = (2, r"\.rodata\.\.Lanon\.[a-f0-9]{32}\.[0-2]", va)
FIELDS = [
    (0xa5, "cmp", 0), (0x15c, "alloc", 0), (0x16c, "same", 16), (0x177, "same", 0),
    (0x1af, "locate", 0), (0x1ee, "alloc", 0), (0x1fe, "trading", 27),
    (0x209, "trading", 16), (0x214, "trading", 0), (0x26d, "cmp", 0),
    (0x317, "locate", 0), (0x35a, "alloc", 0), (0x36f, "staking", 27),
    (0x37a, "staking", 16), (0x385, "staking", 0), (0x3ea, "write", 0),
    (0x419, "oom", 0), (0x429, "oom", 0),
]


def build(deps, reverse=False):
    lib, = sorted(deps.glob("libtikv_jemallocator-*.rlib"))
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        src = (HERE / "core_link.rs").read_text()
        if reverse:
            require(src.count("trading == p.0") == 1, "control")
            src = src.replace("trading == p.0", "p.0 == trading")
        Path(folder, "core_link.rs").write_text(src)
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "--extern", f"tikv_jemallocator={lib}",
                        f"-Ldependency={deps}", "core_link.rs"], cwd=folder, check=True)
        objects = [p.read_bytes() for p in sorted(Path(folder).glob("core_link.core_link.*.rcgu.o"))]
    data, = [b for b in objects if ELFFile(io.BytesIO(b)).get_section_by_name(".text.request")]
    elf = ELFFile(io.BytesIO(data))
    rela = elf.get_section_by_name(".rela.text.request")
    idx = rela["sh_info"]
    section = elf.get_section(idx)
    symbol, = elf.get_section_by_name(".symtab").get_symbol_by_name("request")
    require((symbol["st_info"]["type"], symbol["st_shndx"], symbol["st_value"], symbol["st_size"],
             section.name, section.data_size) == ("STT_FUNC", idx, 0, 1069, ".text.request", 1069), "extent")
    body = section.data()
    fields = []
    names = {}
    for rel, (at, role, delta) in zip(rela.iter_relocations(), FIELDS, strict=True):
        kind, pattern, va = REFERENCES[role]
        sym = elf.get_section(rela["sh_link"]).get_symbol(rel["r_info_sym"])
        require(body[at:at+4] == bytes(4) and sym["st_value"] == 0, "unplaced")
        require((rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (at, kind, delta-4), "RELA")
        if kind == 2:
            ro = elf.get_section(sym["st_shndx"])
            require(sym["st_info"]["type"] == "STT_SECTION" and ro.data() == MESSAGES[va], "literal")
            name = ro.name
        else:
            require(sym["st_shndx"] == "SHN_UNDEF", "external")
            name = sym.name
        require(re.fullmatch(pattern, name) and names.setdefault(role, name) == name, "symbol")
        fields.append(dict(offset=at, width=4, kind=kind, addend=delta-4, symbol=name))
    require(len(set(names.values())) == len(REFERENCES), "bindings")
    return body, fields, unwind.Object(data).frame(idx, 0)


def extent(image, start, size):
    require(image.fdes[start]["end"] == start + size, "FDE")
    data = image.body(start, size)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    require(sum(n for _, n, _, _ in md.disasm_lite(data, start)) == size, "decode")
    return data


def bindings(image):
    refs = {}
    for slot, address, length in [(0x64df480, 0x6355830, 194), (0x64df498, 0x141e264, 21),
                                  (None, 0x4559130, 571), (None, 0x3ce1080, 1325)]:
        if slot:
            require(image.slots[slot] == hex(address), "GOT")
        refs[hex(address)] = dict(slot=slot, end=address+length, sha256=digest(extent(image, address, length)))
    elf = ELFFile(io.BytesIO(image.data))
    table = elf.get_section_by_name(".rela.dyn")
    rel, = [r for r in table.iter_relocations() if r["r_offset"] == 0x64dfb50]
    require(rel["r_info_type"] == 6 and rel["r_addend"] == 0 and
            elf.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"]).name == "memcmp", "dynamic")
    refs["0x64dfb50"] = dict(symbol="memcmp", kind=6)
    require(image.slots[0x64e7f20] == hex(START), "request slot")
    callers = []
    for start, add in [(0x2c78640, 0x40a0), (0x5611bd0, 0x40a0), (0x5611a20, 0x4c10)]:
        b = extent(image, start, 425)
        require(b[0x162:0x16e] == bytes.fromhex("4881c6")+struct.pack("<I", add)+bytes.fromhex("4889dfff15")
                and start+0x172+struct.unpack_from("<i", b, 0x16e)[0] == 0x64e7f20, "caller")
        callers.append(dict(start=start, end=start+425, sha256=digest(b), call=start+0x16c,
                            witness_hex=b[0x162:0x172].hex(), links=add))
    return dict(request_slot=0x64e7f20, callers=callers, references=refs)


def check(built, target, messages, frame):
    body, fields, compiled = built
    require(messages == MESSAGES, "literal")
    require(unwind.cause(compiled, frame) == "equal" and frame["lsda"] is None
            and frame["personality"] is None, "unwind")
    dests = [START+off+4+struct.unpack_from("<i", target, off)[0] for off, _, _ in FIELDS]
    require(dests == [REFERENCES[role][2]+delta for _, role, delta in FIELDS], "destinations")
    metrics = compare(body, target, fields)
    require(metrics["relocation_qualified"] and metrics["equal_non_relocation_bytes"] == 997, "text")
    return metrics, dests


def controls(built, target, messages, frame):
    def flip(data, i):
        return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]

    cases = [(flip(target, i), messages, frame) for i in range(len(target))]
    cases.extend((target, {**messages, va: flip(msg, i)}, frame)
                 for va, msg in messages.items() for i in range(len(msg)))
    cases.append((target, messages, dict(frame, cfa=flip(frame["cfa"], 3))))
    for args in cases:
        try:
            check(built, *args)
        except ValueError:
            continue
        raise ValueError("accepted mutation")
    return len(cases)


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    bodies, census = base + "/bodies.bin", base + "/census.json"
    row, = records
    window = dict(
        id=WINDOW_PREFIX+"469fa60", label="LinkStakingUser pending relationship request 0x469fa60",
        component="action-dispatch", target="node115", start=START, end=START+1069,
        target_body_sha256=row["target_body_sha256"],
        boundary_basis="Complete #115 FDE, three caller GOT references, Rust FUNC and CFI",
        source_kind="first-party clean-room rebuild", evidence=census,
        source=dict(path=bodies, encoding="binary", offset=0, body_sha256=row["source_body_sha256"]),
        relocations=dict(path=census, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={bodies: bodies_sha, census: census_sha})


def shape(doc):
    for row in [doc["records"][0], doc["control"]]:
        for field, (_, role, _) in zip(row["relocations"], FIELDS, strict=True):
            require(re.fullmatch(REFERENCES[role][1], field["symbol"]), "symbol class")
            field["symbol"] = role
    return doc


def main(write):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    image = unwind.load_target()
    require(digest(image.data) == SHA, "node identity")
    print("RE-010-node115-link-request", "node115", SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    target_dir = work / "token-spec-deps"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j4",
                    "-p", "ad_val_ref", "--target-dir", str(target_dir)], cwd=HARNESS, check=True)
    deps = target_dir / "release/deps"
    built = build(deps)
    require(built == build(deps), "repeat build")
    body, fields, _ = built
    target = extent(image, START, 1069)
    frame = image.frame(START)
    messages = {}
    for va, text in MESSAGES.items():
        offset = image._offset(".rodata", va)
        messages[va] = image.data[offset:offset+len(text)]
    metrics, destinations = check(built, target, messages, frame)
    n = controls(built, target, messages, frame)
    alt, rel, _ = build(deps, True)
    negative = compare(alt, target, rel)
    diff = negative["non_relocation_difference_offsets"]
    require(diff == [43, 44, 45, 46, 48, 49, 50, 51], "reversed comparison")
    row = dict(start=START, end=START+1069, source_offset=0, source_body_sha256=digest(body),
               target_hex=target.hex(), target_body_sha256=digest(target), relocations=fields,
               destinations=destinations, comparison=metrics, fde=frame["fde"], cfa=frame["cfa"].hex(),
               cie=frame["cie"].hex(), lsda=frame["lsda"], personality=frame["personality"])
    doc = dict(node_sha256=SHA, flags=FLAGS, bindings=bindings(image), records=[row],
               messages={hex(k): v.hex() for k, v in messages.items()},
               control=dict(source_hex=alt.hex(), relocations=rel, comparison=negative))
    bodies, census = HERE / "bodies.bin", HERE / "census.json"
    if write:
        bodies.write_bytes(body)
        census.write_text(json.dumps(doc, indent=2)+"\n")
    require(bodies.read_bytes() == body, "compiler body")
    require(shape(json.loads(census.read_bytes())) == shape(json.loads(json.dumps(doc))), "archive")
    print(hex(START), [hex(d) for d in destinations])
    print(metrics, "equal frame, rejected", n, "mutations, reversed comparison differs at", diff)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
