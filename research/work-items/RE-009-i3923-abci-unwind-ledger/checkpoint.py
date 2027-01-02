"""Place the explicit-buffer checkpoint object using the documented node #115 layout."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import tempfile

from elftools.elf.elffile import ELFFile
from blocking import build
from ledger import (CHECKPOINT, HERE, ROOT, STEP2, checkpoint_bindings, checkpoint_frame,
                    place_checkpoint, require, uc)


def check_definition(directory, symbol):
    """When Display moves to a sibling object, bind its full symbol before normalization."""
    definitions = []
    for other in directory.glob("driver.adapter.*.rcgu.o"):
        elf = ELFFile(io.BytesIO(other.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").get_symbol_by_name(symbol) or []:
            if sym["st_shndx"] != "SHN_UNDEF":
                definitions.append((elf.get_section(sym["st_shndx"]).name, sym["st_value"], sym["st_info"]["type"]))
    require(definitions == [(".text." + symbol, 0, "STT_FUNC")], "checkpoint Display definition")


def extract(directory, *, neighbor=False):
    hits = []
    for path in directory.glob("driver.adapter.*.rcgu.o"):
        raw = path.read_bytes()
        obj = uc.Object(raw)
        elf = ELFFile(io.BytesIO(raw))
        symbols = elf.get_section_by_name(".symtab")
        for names, section, offset, size in obj.functions():
            if not any(n.startswith("_ZN7adapter10checkpoint17h") for n in names):
                continue
            body, _ = obj.body(section, offset, size)
            require(offset == 0 and len(elf.get_section(section).data()) == size, "whole checkpoint symbol")
            fields = []
            for at, (kind, index, addend) in sorted(obj.relocations(section).items()):
                sym = symbols.get_symbol(index)
                name = sym.name or elf.get_section(sym["st_shndx"]).name
                if neighbor and at == 0x396 and sym["st_shndx"] == "SHN_UNDEF":
                    check_definition(directory, name)
                    name = ".text." + name
                label = re.sub(r"17h[0-9a-f]{16}E$", "", name.split(".llvm.")[0])
                label = re.sub(r"anon\.[0-9a-f]{32}\.", "anon.", label)
                fields.append(dict(offset=at, kind=kind, addend=addend, width=4, symbol=label))
            bindings = checkpoint_bindings()
            for field, expected in zip(fields, bindings, strict=True):
                require(dict(field, destination=expected["destination"]) == expected,
                        f"checkpoint role mismatch {field} vs {expected}")
            frame = obj.frame(section, offset)
            hits.append((body, bindings, {k: frame[k] for k in ("start", *uc.FIELDS, "sites")}))
    result, = hits
    return result


def compare(directory):
    raw, fields, frame = extract(directory)
    placed = place_checkpoint(raw, fields)
    # Load the target only after computing the entire placement.
    target = uc.load_target()
    import capstone
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    instructions = list(decoder.disasm(placed, CHECKPOINT))
    require(len(instructions) == 231 and sum(i.size for i in instructions) == len(raw), "checkpoint decode")
    for field in fields:
        pc = CHECKPOINT + field["offset"]
        ins, = [i for i in instructions if i.address <= pc < i.address + i.size]
        require(pc + 4 == ins.address + ins.size, "checkpoint operand")
        if field["kind"] == 22:
            require(ins.mnemonic == "mov" and ins.reg_name(ins.operands[0].reg) == "r12"
                    and ins.operands[1].imm == field["destination"], "checkpoint TLS register")
        elif ins.disp_size == 4:
            require(ins.address + ins.disp_offset == pc and ins.address + ins.size + ins.disp == field["destination"],
                    "checkpoint displacement")
        else:
            require(ins.mnemonic == "call" and ins.imm_size == 4 and ins.address + ins.imm_offset == pc
                    and ins.operands[0].imm == field["destination"], "checkpoint branch")
    record = dict(target_sha256=uc.SHA256, start=CHECKPOINT, end=CHECKPOINT + len(raw),
                  source_body_sha256=hashlib.sha256(raw).hexdigest(), target_body_sha256=hashlib.sha256(placed).hexdigest(),
                  instructions=len(instructions), raw_equal_bytes=sum(a == b for a, b in zip(raw, placed)),
                  relocations=fields, compiled=frame)
    data = json.dumps(record, default=bytes.hex, indent=2) + "\n"
    require(checkpoint_frame(target, json.loads(data), raw, placed)[1] == "padding", "checkpoint unwind")
    return data, raw, placed


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        build(directory, explicit=True)
        data, raw, placed = compare(directory)
    if args.stdout:
        print(json.dumps([data, raw.hex(), placed.hex()]))
    else:
        require(data == (HERE / "checkpoint.json").read_text() and raw == (HERE / "checkpoint.bin").read_bytes()
                and placed == (HERE / "placed.bin").read_bytes(), "checkpoint build")


if __name__ == "__main__":
    main()
