"""RE-010 #3919. Spot pair validation in two upper #115 exchange layouts."""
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
from bole_rate115 import load_image
from byte_progress import compare, digest, require

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PAIRS = {
    "compact": (0x55CAE20, 0x5439D70, 0x55C4CC0, 0x3AD8),
    "extended": (0x55CAF60, 0x5439240, 0x55C5530, 0x4648),
}
TEXT = b"cannot use USDC as base token"
FIELDS = ((0x8c, 4, "7decimal17h"), (0xb4, 4, "drop_in_place$LT$exchange_pair..err..L1Err$GT$"),
          (0xe8, 4, "5apply17h"), (0x103, 2, ".rodata."))
CMP = bytes.fromhex("807c241c00")
STORE = bytes.fromhex("66c7842490000000b000")


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                        "--quiet", "--target-dir", tmp, "--", "--emit=obj"], cwd=HERE, check=True)
        obj, = (Path(tmp) / "release/deps").glob("*.o")
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
        result = {}
        for name, (_, _, _, offset) in PAIRS.items():
            rela = elf.get_section_by_name(".rela.text." + name)
            text = elf.get_section(rela["sh_info"])
            require(text.name == ".text." + name, "section")
            fields = []
            for rel, (pos, kind, fragment) in zip(rela.iter_relocations(), FIELDS, strict=True):
                sym = elf.get_section(rela["sh_link"]).get_symbol(rel["r_info_sym"])
                section = elf.get_section(sym["st_shndx"])
                require((rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (pos, kind, -4)
                        and sym["st_value"] == 0 and fragment in section.name, "RELA")
                require(text.data()[pos:pos+4] == bytes(4), "placed operand")
                if pos == 0xe8:
                    require(section.data().startswith(b"\x48\x81\xc6" + struct.pack("<I", offset)), "apply layout")
                if kind == 2:
                    require(section.data() == TEXT, "object message")
                fields.append(dict(offset=pos, width=4, kind=kind, addend=-4, section=section.name))
            result[name] = text.data(), fields
        return result


def fde(image, start, length):
    require(image.exact_fde(start) == (start, start+length), "FDE")
    at = image.offset(start)
    data = image.blob[at:at+length]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    require(sum(n for _, n, _, _ in md.disasm_lite(data, start)) == length, "decode")
    return data


def destination(data, va, field):
    return va + field + 4 + struct.unpack_from("<i", data, field)[0]


def check(name, body, fields, target, caller, inner):
    start, parent, apply, books = PAIRS[name]
    require(caller[0x346:0x359].hex() == "4983c408488d7c24204c89f64c89fa4c89e1e8"
            and destination(caller, parent, 0x359) == start, "caller")
    require(caller[0x35d:0x375].hex() == "0fb74424203da20100000f85b7020000488b442428c60309", "success")
    require(inner[0x35c:0x363] == b"\x49\x8d\xbe" + struct.pack("<I", books)
            and inner[0x36e] == 0xe8 and destination(inner, apply, 0x36f) == 0x591e620, "books")
    destinations = [destination(target, start, f["offset"]) for f in fields]
    require(destinations == [0x5c43c60, 0x42320d0, apply, 0x92a2af], "binding")
    # Keep both instruction orders intact. Only real ELF relocations go to compare().
    metrics = compare(body, target, fields)
    require(target[0x90:0x9f] == CMP + STORE and body[0x90:0x9f] == STORE + CMP, "conversion")
    require(metrics["non_relocation_difference_offsets"] == list(range(0x90, 0x9e))
            and not metrics["relocation_qualified"], "unexpected differences")
    return metrics, destinations


def main(save):
    image = load_image(expected=SHA)
    print(HERE.name, "node115", SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    (ROOT / "work").mkdir(exist_ok=True)
    compiled = build()
    require(compiled == build(), "two clean builds")
    print("Two clean release objects agree on both wrappers and their RELA bindings")
    for start, n in [(0x5c43c60, 1453), (0x42320d0, 842), (0x591e620, 621)]:
        fde(image, start, n)
    sec = image.named[".rodata"]
    at = image.offset(0x92a2af)
    require(sec["offset"] <= at <= sec["offset"] + sec["size"] - len(TEXT)
            and image.blob[at:at+len(TEXT)] == TEXT, "target message")
    records = []
    for name, (start, parent, apply, books) in PAIRS.items():
        body, fields = compiled[name]
        target = fde(image, start, 308)
        caller = fde(image, parent, 2864)
        inner = fde(image, apply, 2148)
        metrics, dests = check(name, body, fields, target, caller, inner)
        print(name, hex(parent+0x358), "->", hex(start), "->", hex(apply), "books", hex(books))
        print(metrics)
        # Re-evaluate the decoded paths independently of the input digest.
        twin = next(x for x in PAIRS.values() if x[0] != start)
        controls = [(0, pos, None) for pos in range(len(target))]
        controls.extend([(1, 0x359, twin[0]), (1, 0x363, None), (2, 0x35f, twin[3]), (0, 0xe8, twin[2])])
        for index, pos, new in controls:
            inputs = list(map(bytearray, (target, caller, inner)))
            if new is None:
                inputs[index][pos] ^= 1
            else:
                value = new if index == 2 else new - (start, parent)[index] - pos - 4
                struct.pack_into("<i", inputs[index], pos, value)
            try:
                check(name, body, fields, *inputs)
            except ValueError:
                continue
            raise ValueError(f"accepted mutation {index} {pos}")
        print("Rejected 308 byte flips, caller and apply redirects, success tag and book offset mutations")
        records.append(dict(name=name, start=hex(start), site=hex(parent+0x358), books=hex(books),
                            object_hex=body.hex(), target_hex=target.hex(), target_sha256=digest(target),
                            relocations=fields, destinations=list(map(hex, dests)), comparison=metrics))
    out = HERE / "comparison.json"
    if save:
        out.write_text(json.dumps(records, indent=2) + "\n")
    # Cargo's crate identity may differ across checkouts. Preserve full section
    # names in the archive and require full equality between the two fresh builds.
    archived = json.loads(out.read_text())
    for items in (records, archived):
        for row in items:
            for field, (_, _, fragment) in zip(row["relocations"], FIELDS, strict=True):
                require(fragment in field.pop("section"), "recorded section")
    require(records == archived, "comparison replay")
    print("Both remain unregistered. No byte credit.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    main(parser.parse_args().save)
