"""RE-010 #3924. Three #115 spot pair guards. Based on MIT RE-010-i3919-exchange-spot-pair."""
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

WINDOW_PREFIX = "node115-dispatch-spot-pair-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = "RE-010-i3919-exchange-spot-pair"
FLAGS = ["--edition=2021", "--crate-name", "exchange_pair", "--crate-type=lib", "--emit=obj",
         "-Copt-level=3", "-Ccodegen-units=1", "-Coverflow-checks=yes"]
# Guard, parent, call offset, continuation, layout witness, message.
PAIRS = {
    "central": (0x2c56940, 0x2948700, 0x2ef, 0x2c53850, 0x3a80, 0x60e695),
    "compact": (0x55cae20, 0x5439d70, 0x358, 0x55c4cc0, 0x3ad8, 0x92a2af),
    "extended": (0x55caf60, 0x5439240, 0x358, 0x55c5530, 0x4648, 0x92a2af),
}
TEXT = b"cannot use USDC as base token"
FIELDS = ((0x8c, 4, "7decimal17h"), (0xb4, 4, "drop_in_place$LT$exchange_pair..err..L1Err$GT$"),
          (0xe8, 4, "5apply17h"), (0x103, 2, ".rodata."))


def build(control=False):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        folder = Path(tmp) / "probe"
        folder.mkdir()
        err = Path(tmp) / BASE / "err.rs"
        err.parent.mkdir()
        err.write_bytes((HERE.parent / BASE / "err.rs").read_bytes())
        src = (HERE / "pair.rs").read_text(encoding="utf-8")
        if control:
            src = src.replace("    let present = value.is_some();\n", "")
            src = src.replace("    debug_assert_eq!(present, result.is_ok());\n", "")
        (folder / "pair.rs").write_text(src, encoding="utf-8")
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "pair.rs", "-o", "pair.o"], cwd=folder, check=True)
        data = (folder / "pair.o").read_bytes()
        obj = unwind.Object(data)
        elf = ELFFile(io.BytesIO(data))
        result = {}
        for name, (_, _, _, _, anchor, _) in PAIRS.items():
            rela = elf.get_section_by_name(".rela.text." + name)
            idx = rela["sh_info"]
            text = elf.get_section(idx)
            symbol, = elf.get_section_by_name(".symtab").get_symbol_by_name(name)
            require((text.name, symbol["st_shndx"], symbol["st_value"], symbol["st_size"]) ==
                    (".text." + name, idx, 0, text.data_size), "symbol extent")
            fields = []
            for rel, (pos, kind, fragment) in zip(rela.iter_relocations(), FIELDS, strict=True):
                sym = elf.get_section(rela["sh_link"]).get_symbol(rel["r_info_sym"])
                section = elf.get_section(sym["st_shndx"])
                require((rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (pos, kind, -4)
                        and sym["st_value"] == 0 and fragment in section.name, "RELA")
                require(text.data()[pos:pos+4] == bytes(4), "placed field")
                if pos == 0xe8:
                    require(section.data().startswith(b"\x48\x81\xc6" + struct.pack("<I", anchor)), "apply layout")
                if kind == 2:
                    require(section.data() == TEXT, "object literal")
                fields.append(dict(offset=pos, width=4, kind=kind, addend=-4, symbol=section.name))
            result[name] = text.data(), fields, obj.frame(idx, 0)
        return result


def extent(image, start, size):
    require(image.fdes[start]["end"] == start + size, "FDE")
    data = image.body(start, size)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    require(sum(n for _, n, _, _ in md.disasm_lite(data, start)) == size, "decode")
    return data


def destination(data, va, field):
    return va + field + 4 + struct.unpack_from("<i", data, field)[0]


def check(name, built, target, caller, inner, literal, frame):
    start, parent, site, apply, anchor, message = PAIRS[name]
    body, fields, compiled = built
    require(unwind.cause(compiled, frame) == "equal" and frame["lsda"] is None, "unwind")
    require(caller[site-18:site+1].hex() == "4983c408488d7c24204c89f64c89fa4c89e1e8"
            and destination(caller, parent, site+1) == start, "caller")
    require(caller[site+5:site+29].hex() == "0fb74424203da20100000f85b7020000488b442428c60309", "success")
    if name == "central":
        require(inner[0x4c:0x53] == b"\x49\x8d\x86" + struct.pack("<I", anchor)
                and inner[0x55:0x5d].hex() == "4183be803a000002", "central witness")
    else:
        require(inner[0x35c:0x363] == b"\x49\x8d\xbe" + struct.pack("<I", anchor)
                and inner[0x36e] == 0xe8 and destination(inner, apply, 0x36f) == 0x591e620, "upper witness")
    destinations = [destination(target, start, f["offset"]) for f in fields]
    require(destinations == [0x5c43c60, 0x42320d0, apply, message] and literal == TEXT, "bindings")
    metrics = compare(body, target, fields)
    require(metrics["relocation_qualified"] and metrics["equal_non_relocation_bytes"] == 292, "body")
    return metrics, destinations


def mutations(name, built, inputs, frame):
    _, _, site, _, _, _ = PAIRS[name]
    flips = [(0, i) for i in range(308)]
    flips += [(1, site+1), (1, site+11), (2, 0x4f if name == "central" else 0x35f), (3, 0)]
    for which, pos in flips:
        changed = list(map(bytearray, inputs))
        changed[which][pos] ^= 1
        try:
            check(name, built, *changed, frame)
        except ValueError:
            continue
        raise ValueError(f"accepted mutation {which} {pos}")
    try:
        check(name, built, *inputs, dict(frame, cfa=frame["cfa"] + b"\x01"))
    except ValueError:
        return len(flips)+1
    raise ValueError("accepted CFA mutation")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    bodies, census = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, row in enumerate(records):
        start = row["start"]
        windows.append(dict(
            id=WINDOW_PREFIX + format(start, "x"), label="SpotDeploy pair guard " + row["name"],
            component="action-dispatch", target="node115", start=start, end=row["end"],
            target_body_sha256=row["target_body_sha256"],
            boundary_basis="Complete #115 FDE, private SpotDeploy call, symbol and unwind comparison",
            source_kind="first-party clean-room rebuild", evidence=census,
            source=dict(path=bodies, encoding="binary", offset=row["source_offset"],
                        body_sha256=row["source_body_sha256"]),
            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


def main(write):
    (ROOT / "work").mkdir(exist_ok=True)
    image = unwind.load_target()
    require(digest(image.data) == SHA, "node identity")
    print(HERE.name, "node115", SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    compiled = build()
    require(compiled == build(), "repeat build")
    control = build(True)
    for va, size in [(0x5c43c60, 1453), (0x42320d0, 842), (0x591e620, 621)]:
        extent(image, va, size)
    records, bodies = [], b""
    for name, (start, parent, site, apply, anchor, message) in PAIRS.items():
        central = name == "central"
        target = extent(image, start, 308)
        caller = extent(image, parent, 2759 if central else 2864)
        inner = extent(image, apply, 2363 if central else 2148)
        at = image._offset(".rodata", message)
        image._offset(".rodata", message + len(TEXT)-1)
        inputs = target, caller, inner, image.data[at:at+len(TEXT)]
        frame = image.frame(start)
        metrics, dests = check(name, compiled[name], *inputs, frame)
        n = mutations(name, compiled[name], inputs, frame)
        body, fields, _ = compiled[name]
        negative, rel, _ = control[name]
        baseline = compare(negative, target, rel)
        require(baseline["non_relocation_difference_offsets"] == list(range(0x90, 0x9e)),
                "order control")
        print(name, hex(parent+site), "->", hex(start), "->", hex(apply), "anchor", hex(anchor))
        print(metrics, "equal frame, rejected", n, "mutations, control 14 differing non-field bytes")
        records.append(dict(name=name, start=start, end=start+308, site=parent+site, anchor=anchor,
                            source_offset=len(bodies), source_body_sha256=digest(body),
                            target_hex=target.hex(), target_body_sha256=digest(target),
                            relocations=fields, destinations=dests, comparison=metrics,
                            fde=frame["fde"], cfa=frame["cfa"].hex(), cie=frame["cie"].hex(),
                            control=dict(source_hex=negative.hex(), relocations=rel, comparison=baseline)))
        bodies += body
    doc = dict(node_sha256=SHA, flags=FLAGS, records=records)
    for path, data in [(HERE / "bodies.bin", bodies),
                       (HERE / "census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, "archive " + path.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
