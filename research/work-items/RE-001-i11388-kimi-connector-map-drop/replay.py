#!/usr/bin/env python3
"""Offline static replay for the #115 Hyper override-map payload destructor."""
import argparse
import hashlib
import json
import platform
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
import elftools
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from x86_115 import load_image  # noqa: E402

MODEL = PACKET / "model.rs"
STUB = PACKET / "stub.c"
OBSERVATIONS = PACKET / "observations.json"
TARGET = ROOT / "artifacts/node/115/hl-node"
BASE_COMMIT = "870e434b4dc35e5f6e7310b1b19d5dd9a6a3ac48"
START = 0x2E8AC00
END = 0x2E8AFB9
LENGTH = END - START
EXPECTED_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_RELOCATION_OFFSETS = (0x37, 0x315, 0x36F, 0x397, 0x39E, 0x3A4, 0x3AD, 0x3B3)
EXPECTED_SCHEDULING_DIFFERENCES = (0x15E, 0x15F, 0x160, 0x162)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def run(args):
    return subprocess.run(args, cwd=ROOT, check=True, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE).stdout.strip()


def symbol_body(path):
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        symbols = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                   if s.name == "destroy"]
        assert len(symbols) == 1, (path, len(symbols))
        symbol = symbols[0]
        section = elf.get_section(symbol["st_shndx"])
        stream.seek(section["sh_offset"] + symbol["st_value"] - section["sh_addr"])
        body = stream.read(symbol["st_size"])
        relocations = []
        rela = elf.get_section_by_name(".rela.text")
        if rela is not None:
            symtab = elf.get_section(rela["sh_link"])
            for relocation in rela.iter_relocations():
                offset = relocation["r_offset"] - symbol["st_value"]
                if not 0 <= offset < len(body):
                    continue
                relocations.append({
                    "offset": hex(offset),
                    "width": 4,
                    "kind": relocation["r_info_type"],
                    "symbol": symtab.get_symbol(relocation["r_info_sym"]).name,
                    "addend": relocation["r_addend"],
                })
    relocations.sort(key=lambda row: int(row["offset"], 16))
    return body, symbol["st_value"], relocations


def build(directory, source, stub_object):
    directory.mkdir()
    output = directory / "probe"
    run([
        "rustc", "--crate-name", "map_drop", "--edition=2021",
        "-C", "opt-level=3", "-C", "overflow-checks=yes",
        "-C", "lto=thin", "-C", "codegen-units=1",
        f"-C", f"link-arg={stub_object}", "-C", "link-arg=-Wl,--emit-relocs",
        str(source), "-o", str(output),
    ])
    body, address, relocations = symbol_body(output)
    return {
        "body": body,
        "address": address,
        "relocations": relocations,
        "file_bytes": output.read_bytes(),
    }


def disassemble(body, address):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    rows = list(decoder.disasm(body, address))
    assert sum(row.size for row in rows) == len(body)
    return decoder, rows


def rip_referents(body, address):
    _, rows = disassemble(body, address)
    result = {}
    for row in rows:
        for operand in row.operands:
            if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
                offset = row.address - address + row.disp_offset
                result[offset] = {
                    "instruction": hex(row.address),
                    "slot": row.address + row.size + operand.mem.disp,
                    "width": row.disp_size,
                    "text": f"{row.mnemonic} {row.op_str}",
                }
    return result


def difference_offsets(target, source):
    assert len(target) == len(source), "extent mismatch"
    return [offset for offset, pair in enumerate(zip(target, source)) if pair[0] != pair[1]]


def masked_equal(target, source, masks):
    return len(target) == len(source) and all(
        offset in masks or left == right
        for offset, (left, right) in enumerate(zip(target, source))
    )


def disassembly_records(rows):
    return [{
        "address": hex(row.address),
        "offset": hex(row.address - rows[0].address),
        "bytes": row.bytes.hex(),
        "instruction": f"{row.mnemonic} {row.op_str}",
    } for row in rows]


def registered_overlaps():
    registry = json.loads((ROOT / "research/byte-windows.json").read_text())
    return [{
        "id": row["id"], "start": hex(row["start"]), "end": hex(row["end"]),
        "evidence": row["evidence"],
    } for row in registry["windows"] if row["start"] < END and row["end"] > START]


def make_observations():
    image = load_image(TARGET, EXPECTED_SHA256)
    assert image.exact_fde(START) == (START, END)
    target = bytes(image.blob[image.offset(START):image.offset(START) + LENGTH])
    assert digest(target) == "1a4930f8070b161b735c97bb30ab3ddb8e11b7d8d9f926ff3b2c9f8066eb85ff"
    relative = image.relative()

    with tempfile.TemporaryDirectory(prefix=".replay-", dir=PACKET) as temporary:
        temporary = Path(temporary)
        stub_object = temporary / "stub.o"
        run(["cc", "-c", str(STUB), "-o", str(stub_object)])
        first = build(temporary / "one", MODEL, stub_object)
        second = build(temporary / "two", MODEL, stub_object)
        assert first["file_bytes"] == second["file_bytes"], "two linked probes differ"

        option_source = temporary / "option.rs"
        option_source.write_text(MODEL.read_text().replace(
            "&mut BTreeMap<String, SocketAddr>",
            "&mut Option<BTreeMap<String, SocketAddr>>",
        ))
        option = build(temporary / "option", option_source, stub_object)

        wrong_value_source = temporary / "wrong-value.rs"
        wrong_value_source.write_text(MODEL.read_text().replace(
            "    net::SocketAddr,\n", "",
        ).replace(
            "    assert!(std::mem::size_of::<SocketAddr>() == 32);\n", "",
        ).replace("SocketAddr", "u64"))
        wrong_value = build(temporary / "wrong-value", wrong_value_source, stub_object)

    source = first["body"]
    assert len(source) == LENGTH
    assert first["relocations"] == second["relocations"]
    assert tuple(int(row["offset"], 16) for row in first["relocations"]) == EXPECTED_RELOCATION_OFFSETS
    masks = {offset for row in first["relocations"] for offset in range(int(row["offset"], 16),
                                                                         int(row["offset"], 16) + 4)}
    assert len(masks) == 32
    differences = difference_offsets(target, source)
    non_relocation_differences = [offset for offset in differences if offset not in masks]
    assert tuple(non_relocation_differences) == EXPECTED_SCHEDULING_DIFFERENCES
    assert len(differences) == 36

    target_referents = rip_referents(target, START)
    relocation_records = []
    for row in first["relocations"]:
        offset = int(row["offset"], 16)
        referent = target_referents[offset]
        assert referent["width"] == 4
        slot = referent["slot"]
        record = dict(row)
        record.update({
            "target_instruction": referent["instruction"],
            "target_slot": hex(slot),
            "target_slot_contents": hex(relative[slot]) if slot in relative else None,
        })
        if slot in (0x645BA48, 0x645BA78):
            record["target_location"] = list(image.location(slot, relative))
        relocation_records.append(record)
    assert [row["target_slot"] for row in relocation_records] == [
        "0x64df4a0", "0x64df4a0", "0x64df4a0", "0x64df4a0",
        "0x645ba48", "0x64df830", "0x645ba78", "0x64df830",
    ]

    # In-memory controls only; no patched executable is emitted or run.
    repaired_schedule = bytearray(source)
    repaired_schedule[0x15E:0x163] = target[0x15E:0x163]
    assert masked_equal(target, repaired_schedule, masks)
    mutated = bytearray(target)
    mutated[0] ^= 1
    assert len(difference_offsets(mutated, source)) == len(differences) + 1
    mutated_relocation = bytearray(target)
    struct.pack_into("<i", mutated_relocation, EXPECTED_RELOCATION_OFFSETS[0],
                     struct.unpack_from("<i", mutated_relocation, EXPECTED_RELOCATION_OFFSETS[0])[0] + 4)
    assert rip_referents(mutated_relocation, START)[EXPECTED_RELOCATION_OFFSETS[0]]["slot"] != 0x64DF4A0
    try:
        difference_offsets(target, source[:-1])
    except AssertionError:
        pass
    else:
        raise AssertionError("truncated body was not rejected")

    _, target_rows = disassemble(target, START)
    _, source_rows = disassemble(source, first["address"])
    option_differences = difference_offsets(target, option["body"])
    wrong_value_differences = (difference_offsets(target, wrong_value["body"])
                               if len(wrong_value["body"]) == LENGTH else [])
    assert len(option_differences) > len(differences)
    assert wrong_value["body"] != source

    return {
        "schema_version": 1,
        "component": "transport / z_forks/hyper-fork connector override map",
        "base_commit": BASE_COMMIT,
        "target_sha256": EXPECTED_SHA256,
        "target_path": "artifacts/node/115/hl-node",
        "coordinate_system": "original ELF virtual addresses; offsets below are body-relative",
        "fde": [hex(START), hex(END)],
        "file_offset": hex(image.offset(START)),
        "length": LENGTH,
        "target_body_sha256": digest(target),
        "target_hex": target.hex(),
        "target_disassembly": disassembly_records(target_rows),
        "source": {
            "model": "model.rs",
            "model_sha256": digest(MODEL.read_bytes()),
            "link_stub": "stub.c",
            "link_stub_sha256": digest(STUB.read_bytes()),
            "kind": "independently authored Rust; link-only allocator stubs",
            "symbol": "destroy",
            "symbol_address": hex(first["address"]),
            "body_sha256": digest(source),
            "body_hex": source.hex(),
            "disassembly": disassembly_records(source_rows),
            "linked_file_sha256": digest(first["file_bytes"]),
            "two_linked_files_equal": True,
        },
        "compiler": {
            "rustc": run(["rustc", "--version"]),
            "cc": run(["cc", "--version"]).splitlines()[0],
            "command": "rustc --crate-name map_drop --edition=2021 -C opt-level=3 -C overflow-checks=yes -C lto=thin -C codegen-units=1 -C link-arg=<stub.o> -C link-arg=-Wl,--emit-relocs model.rs -o <probe>",
            "stub_command": "cc -c stub.c -o <stub.o>",
            "probe_executed": False,
        },
        "tools": {
            "python": platform.python_version(),
            "platform": f"{platform.system()} {platform.machine()}",
            "capstone": capstone.__version__,
            "pyelftools": elftools.__version__,
        },
        "metrics": {
            "raw_equal_bytes": LENGTH - len(differences),
            "total_bytes": LENGTH,
            "relocation_bytes": len(masks),
            "non_relocation_bytes": LENGTH - len(masks),
            "non_relocation_equal_bytes": LENGTH - len(masks) - len(non_relocation_differences),
            "relocation_masked_equal_bytes": LENGTH - len(non_relocation_differences),
            "complete_relocation_qualified_match": False,
            "difference_offsets": [hex(offset) for offset in differences],
            "non_relocation_difference_offsets": [hex(offset) for offset in non_relocation_differences],
        },
        "scheduling_difference": {
            "range": ["0x15e", "0x163"],
            "target_hex": target[0x15E:0x163].hex(),
            "source_hex": source[0x15E:0x163].hex(),
            "target_instructions": "xor eax,eax; xor r12d,r12d",
            "source_instructions": "xor r12d,r12d; xor eax,eax",
        },
        "relocations": relocation_records,
        "registered_overlaps": registered_overlaps(),
        "controls": {
            "two_builds": "entire linked files are equal",
            "schedule_localization": "copying only the five target scheduling bytes in memory gives equality after the 32 actual relocation bytes are masked; no patched artifact emitted",
            "unmasked_opcode_mutation": "one flipped prologue byte adds one difference",
            "relocation_referent_mutation": "changing the first target RIP displacement changes the resolved allocator slot and is rejected",
            "length_mutation": "truncated source body is rejected",
            "option_wrapper": {
                "length": len(option["body"]),
                "raw_equal_bytes": LENGTH - len(option_differences),
                "difference_count": len(option_differences),
                "result": "rejected: outer Option drop has different entry and return paths",
            },
            "wrong_value_type": {
                "length": len(wrong_value["body"]),
                "body_sha256": digest(wrong_value["body"]),
                "raw_equal_bytes_within_common_extent": (LENGTH - len(wrong_value_differences)
                                                          if wrong_value_differences else None),
                "result": "rejected: BTreeMap<String, u64> generates a different body",
            },
        },
        "execution": "No captured or generated executable was run. rustc and cc only compiled/linked static probes.",
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    observed = make_observations()
    if args.record:
        OBSERVATIONS.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n")
    else:
        expected = json.loads(OBSERVATIONS.read_text())
        assert observed == expected, "fresh observations differ; use --record only after reviewing every difference"
    print(json.dumps({
        "status": "recorded" if args.record else "verified",
        "target": observed["fde"],
        "raw_equal": f"{observed['metrics']['raw_equal_bytes']}/{LENGTH}",
        "non_relocation_equal": f"{observed['metrics']['non_relocation_equal_bytes']}/{observed['metrics']['non_relocation_bytes']}",
        "complete_match": observed["metrics"]["complete_relocation_qualified_match"],
        "registered_overlaps": len(observed["registered_overlaps"]),
        "executed_probe": False,
    }, indent=2))


if __name__ == "__main__":
    main()
