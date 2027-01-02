#!/usr/bin/env python3
"""Resolve the four residual destructor bytes using two Rust 1.95.0 objects.

Static/offline only: compile probes, parse ELF and x86 bytes, never execute either
captured or generated machine code.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import platform
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
import elftools
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_REG_RIP
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
OPS_PACKET = ROOT / "research/work-items/RE-001-node115-alt-l1map-ops"
sys.path.insert(0, str(ROOT / "tools"))
from x86_115 import load_image  # noqa: E402

spec = importlib.util.spec_from_file_location("l1map_ops_rebuild", OPS_PACKET / "rebuild.py")
ops = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ops)

MODEL = PACKET / "model.rs"
STUB = PACKET / "stub.c"
LAYOUT = PACKET / "layout.rs"
OBSERVATIONS = PACKET / "observations.json"
TARGET = ROOT / "artifacts/node/115/hl-node"
BASE_COMMIT = "375aeb7a680b955d7e2fa2a18e270c2dd7e7dec9"
START = 0x2E8AC00
END = 0x2E8AFB9
LENGTH = END - START
ZERO_START = 0x15E
ZERO_END = 0x163
NEXT_RELOCATION = 0x315
EXPECTED_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_TARGET_BODY_SHA256 = "1a4930f8070b161b735c97bb30ab3ddb8e11b7d8d9f926ff3b2c9f8066eb85ff"
EXPECTED_CURRENT_BODY_SHA256 = "3637fe3ef65e678f597c68f0a9bc35f23eb3ce9c055f617cde84ac61213cea38"
EXPECTED_SOCKET_BODY_SHA256 = "ff15ba9febbe90353cb70e90b830221e8e2a469028664adac4b6145e18f93c83"
EXPECTED_RELOCATION_OFFSETS = (0x37, 0x315, 0x36F, 0x397, 0x39E, 0x3A4, 0x3AD, 0x3B3)
EXPECTED_SOCKET_DIFFERENCES = (0x15E, 0x15F, 0x160, 0x162)
EXPECTED_ZERO_EFFECT = {
    "registers": {"rax": 0, "r12": 0},
    "flags": {"CF": 0, "OF": 0, "SF": 0, "ZF": 1, "PF": 1, "AF": "undefined"},
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def run(args, cwd=ROOT, env=None):
    result = subprocess.run(args, cwd=cwd, env=env, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)
    if result.returncode:
        raise RuntimeError(json.dumps({
            "command": args,
            "returncode": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
        }, indent=2))
    return result.stdout.strip()


def symbol_body(path):
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        symbols = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                   if s.name == "destroy"]
        if not (len(symbols) == 1):
            raise AssertionError((path, len(symbols)))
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


def build_socket(directory, stub_object):
    directory.mkdir()
    output = directory / "probe"
    run([
        "rustc", "+1.95.0", "--crate-name", "map_drop", "--edition=2021",
        "-C", "opt-level=3", "-C", "overflow-checks=yes",
        "-C", "lto=thin", "-C", "codegen-units=1",
        "-C", f"link-arg={stub_object}", "-C", "link-arg=-Wl,--emit-relocs",
        str(MODEL), "-o", str(output),
    ])
    body, address, relocations = symbol_body(output)
    return {
        "body": body,
        "address": address,
        "relocations": relocations,
        "file_bytes": output.read_bytes(),
    }


def build_current(directory):
    env = {
        **os.environ,
        "CARGO_NET_OFFLINE": "true",
        "CARGO_TARGET_DIR": str(directory),
        "RUSTFLAGS": "-Csymbol-mangling-version=v0 -Csave-temps",
    }
    run([
        "cargo", "+1.95.0", "build", "--release", "--locked", "--offline",
        "--bin", "l1map_copies_string",
    ], cwd=OPS_PACKET, env=env)
    return ops.functions(directory), (directory / "release/l1map_copies_string").read_bytes()


def compile_layout(directory):
    output = directory / "layout.rmeta"
    run([
        "rustc", "+1.95.0", "--crate-name", "zero_order_layout", "--edition=2021",
        "--crate-type=lib", f"--emit=metadata={output}", str(LAYOUT),
    ])
    if not (output.is_file() and output.stat().st_size):
        raise AssertionError()


def decoder():
    result = Cs(CS_ARCH_X86, CS_MODE_64)
    result.detail = True
    return result


def disassemble(body, address):
    rows = list(decoder().disasm(body, address))
    if not (sum(row.size for row in rows) == len(body)):
        raise AssertionError()
    return rows


def zero_block_effect(block):
    """Parse exactly two independent 32-bit XOR-zero instructions."""
    rows = list(decoder().disasm(block, 0))
    if len(rows) != 2 or sum(row.size for row in rows) != len(block):
        raise ValueError("not exactly two complete instructions")
    registers = {}
    names = {"eax": "rax", "r12d": "r12"}
    for row in rows:
        if row.mnemonic != "xor" or len(row.operands) != 2:
            raise ValueError("not two XOR instructions")
        left, right = row.operands
        if (left.type != X86_OP_REG or right.type != X86_OP_REG
                or left.reg != right.reg or left.size != 4 or right.size != 4):
            raise ValueError("not 32-bit XOR-zero")
        name = row.reg_name(left.reg)
        if name not in names or names[name] in registers:
            raise ValueError("wrong or duplicate destination register")
        # Writing a 32-bit GPR zero-extends into its 64-bit parent.
        registers[names[name]] = 0
    return {
        "registers": registers,
        "flags": dict(EXPECTED_ZERO_EFFECT["flags"]),
    }


def checked_zero_effect(block):
    effect = zero_block_effect(block)
    if effect != EXPECTED_ZERO_EFFECT:
        raise ValueError(f"wrong zeroing state: {effect}")
    return effect


def rejected_zero_control(block):
    try:
        checked_zero_effect(block)
    except ValueError as error:
        return f"rejected: {error}"
    raise AssertionError("invalid zeroing mutation was accepted")


def rip_referents(body, address):
    result = {}
    for row in disassemble(body, address):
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
    if not (len(target) == len(source)):
        raise AssertionError("extent mismatch")
    return [offset for offset, pair in enumerate(zip(target, source)) if pair[0] != pair[1]]


def zero_disassembly(block):
    return [f"{row.mnemonic} {row.op_str}" for row in disassemble(block, 0)]


def first_register_read(rows, aliases):
    for row in rows:
        # Capstone reports padding address registers as NOP inputs; architectural
        # NOPs do not read them, so they are not value dependencies here.
        if row.mnemonic.startswith("nop"):
            continue
        reads, _ = row.regs_access()
        names = {row.reg_name(reg) for reg in reads}
        if names & aliases:
            return {"offset": hex(row.address - rows[0].address + ZERO_END),
                    "instruction": f"{row.mnemonic} {row.op_str}"}
    raise AssertionError(f"register read not found: {aliases}")


def registry_record():
    path = ROOT / "research/byte-windows/dep-rust-core-02.json"
    rows = json.loads(path.read_text())["windows"]
    matches = [row for row in rows if row.get("id") == "node115-alt-l1map-ops-2e8ac00"]
    if not (len(matches) == 1):
        raise AssertionError()
    row = matches[0]
    if not ((row["start"], row["end"]) == (START, END)):
        raise AssertionError()
    if not (row["evidence"] == "research/work-items/RE-001-node115-alt-l1map-ops/records.json"):
        raise AssertionError()
    if not (row["target_body_sha256"] == EXPECTED_TARGET_BODY_SHA256):
        raise AssertionError()
    if not (row["source"]["body_sha256"] == EXPECTED_CURRENT_BODY_SHA256):
        raise AssertionError()
    if not (row["source"]["offset"] == 831 and row["source"]["length"] == LENGTH):
        raise AssertionError()
    if not (row["relocations"]["pointer"] == ["records", 105, "relocations"]):
        raise AssertionError()
    return row


def make_observations():
    image = load_image(TARGET, EXPECTED_SHA256)
    if not (image.exact_fde(START) == (START, END)):
        raise AssertionError()
    target = bytes(image.blob[image.offset(START):image.offset(START) + LENGTH])
    if not (digest(target) == EXPECTED_TARGET_BODY_SHA256):
        raise AssertionError()

    records = json.loads((OPS_PACKET / "records.json").read_text())
    registered_record = records["records"][105]
    if not (registered_record["start"] == START and registered_record["end"] == END):
        raise AssertionError()
    current_function = records["functions"][registered_record["function"]]
    symbol = current_function["symbol"]
    if not (current_function["length"] == LENGTH and current_function["source_offset"] == 831):
        raise AssertionError()

    with tempfile.TemporaryDirectory(prefix=".replay-", dir=PACKET) as temporary:
        temporary = Path(temporary)
        built, current_file = build_current(temporary / "current-cargo")
        if not (symbol in built):
            raise AssertionError()
        current_entry = built[symbol]
        current_code, current_relocations, current_table = ops.describe(current_entry)
        target_body, operands = ops.compare(ops.insert.Target(), START, current_code,
                                            current_relocations, current_table)
        if not (target_body == target):
            raise AssertionError()

        stub_object = temporary / "stub.o"
        run(["cc", "-c", str(STUB), "-o", str(stub_object)])
        first = build_socket(temporary / "socket-one", stub_object)
        second = build_socket(temporary / "socket-two", stub_object)
        if not (first["file_bytes"] == second["file_bytes"]):
            raise AssertionError("two linked SocketAddr probes differ")
        compile_layout(temporary)

    if not (len(current_code) == LENGTH):
        raise AssertionError()
    if not (digest(current_code) == EXPECTED_CURRENT_BODY_SHA256):
        raise AssertionError()
    if not (current_relocations == current_function["relocations"]):
        raise AssertionError()
    if not (current_table.hex() == current_function["exception_table"]):
        raise AssertionError()
    if not (current_table.hex() == "ffff0110009b0700009b070db70700a807110000"):
        raise AssertionError()
    if not (registered_record["target_body_sha256"] == digest(target)):
        raise AssertionError()
    if not (registered_record["source_body_sha256"] == digest(current_code)):
        raise AssertionError()
    if not (registered_record["source_offset"] == current_function["source_offset"]):
        raise AssertionError()
    if not (registered_record["operands"] == operands):
        raise AssertionError()
    if not (registered_record["relocations"] == [
        {"offset": row["offset"], "kind": row["kind"], "width": 4, "addend": row["addend"]}
        for row in current_relocations
    ]):
        raise AssertionError()
    masks = {offset for row in current_relocations
             for offset in range(row["offset"], row["offset"] + 4)}
    if not (tuple(row["offset"] for row in current_relocations) == EXPECTED_RELOCATION_OFFSETS):
        raise AssertionError()
    if not (len(masks) == 32):
        raise AssertionError()

    socket = first["body"]
    if not (len(socket) == LENGTH and digest(socket) == EXPECTED_SOCKET_BODY_SHA256):
        raise AssertionError()
    if not (first["relocations"] == second["relocations"]):
        raise AssertionError()
    if not (tuple(int(row["offset"], 16) for row in first["relocations"]) == EXPECTED_RELOCATION_OFFSETS):
        raise AssertionError()
    # Site, kind and width match; raw linked-object addends for the two local
    # Location constants legitimately differ from the Cargo object's normalized
    # constant relocations. The existing comparator validates their referents.
    socket_sites = [(int(row["offset"], 16), row["kind"], row["width"])
                    for row in first["relocations"]]
    current_sites = [(row["offset"], row["kind"], row["width"])
                     for row in registered_record["relocations"]]
    if not (socket_sites == current_sites):
        raise AssertionError()

    current_differences = difference_offsets(target, current_code)
    current_non_relocation = [offset for offset in current_differences if offset not in masks]
    socket_differences = difference_offsets(target, socket)
    socket_non_relocation = [offset for offset in socket_differences if offset not in masks]
    if not (not current_non_relocation):
        raise AssertionError()
    if not (len(current_differences) == 32):
        raise AssertionError()
    if not (tuple(socket_non_relocation) == EXPECTED_SOCKET_DIFFERENCES):
        raise AssertionError()
    if not (len(socket_differences) == 36):
        raise AssertionError()

    target_zero = target[ZERO_START:ZERO_END]
    current_zero = current_code[ZERO_START:ZERO_END]
    socket_zero = socket[ZERO_START:ZERO_END]
    if not (target_zero == current_zero == bytes.fromhex("31c04531e4")):
        raise AssertionError()
    if not (socket_zero == bytes.fromhex("4531e431c0")):
        raise AssertionError()
    target_effect = checked_zero_effect(target_zero)
    socket_effect = checked_zero_effect(socket_zero)
    if not (target_effect == socket_effect):
        raise AssertionError()

    # The first downstream comparison consumes R12 and replaces all flags used
    # by JB. RAX is first consumed by the later LEA. Both objects have identical
    # bytes from the end of the zero block through the byte before relocation 2.
    downstream = target[ZERO_END:NEXT_RELOCATION]
    if not (current_code[ZERO_END:NEXT_RELOCATION] == downstream):
        raise AssertionError()
    if not (socket[ZERO_END:NEXT_RELOCATION] == downstream):
        raise AssertionError()
    rows = [row for row in disassemble(target, START)
            if ZERO_END <= row.address - START < NEXT_RELOCATION]
    if not (f"{rows[0].mnemonic} {rows[0].op_str}" == "movzx ecx, word ptr [rdi + 0x272]"):
        raise AssertionError()
    if not (rows[0].address - START == ZERO_END):
        raise AssertionError()
    if not (f"{rows[1].mnemonic} {rows[1].op_str}" == "cmp r12, rcx"):
        raise AssertionError()
    if not (rows[1].address - START == 0x16A):
        raise AssertionError()
    if not (f"{rows[2].mnemonic} {rows[2].op_str}" == "jb 0x2e8acba"):
        raise AssertionError()
    first_r12 = first_register_read(rows, {"r12", "r12d", "r12w", "r12b"})
    first_rax = first_register_read(rows, {"rax", "eax", "ax", "al"})
    if not (first_r12 == {"offset": "0x16a", "instruction": "cmp r12, rcx"}):
        raise AssertionError()
    if not (first_rax == {"offset": "0x190", "instruction": "lea r12, [rax + 1]"}):
        raise AssertionError()

    negative_controls = {
        "xor_ecx_instead_of_eax": rejected_zero_control(bytes.fromhex("31c94531e4")),
        "xor_r13d_instead_of_r12d": rejected_zero_control(bytes.fromhex("31c04531ed")),
        "nonzero_mov_al_1": rejected_zero_control(bytes.fromhex("b0014531e4")),
        "truncated_pair": rejected_zero_control(target_zero[:-1]),
    }

    target_referents = rip_referents(target, START)
    original_slot = target_referents[EXPECTED_RELOCATION_OFFSETS[0]]["slot"]
    if not (original_slot == 0x64DF4A0):
        raise AssertionError()
    mutated_relocation = bytearray(target)
    struct.pack_into("<i", mutated_relocation, EXPECTED_RELOCATION_OFFSETS[0],
                     struct.unpack_from("<i", mutated_relocation,
                                        EXPECTED_RELOCATION_OFFSETS[0])[0] + 4)
    mutated_slot = rip_referents(mutated_relocation, START)[EXPECTED_RELOCATION_OFFSETS[0]]["slot"]
    if not (mutated_slot != original_slot):
        raise AssertionError()
    first_relocation = current_relocations[0]
    try:
        ops.insert.resolve(ops.insert.Target(), START, bytes(mutated_relocation),
                           (first_relocation["offset"], first_relocation["kind"],
                            first_relocation["addend"], first_relocation["symbol"]))
    except (ValueError, KeyError) as error:
        relocation_rejection = f"rejected: {type(error).__name__}: {error}"
    else:
        raise AssertionError("invalid relocation referent was accepted")

    window = registry_record()
    return {
        "schema_version": 1,
        "component": "transport / z_forks/hyper-fork connector override-map payload destructor",
        "base_commit": BASE_COMMIT,
        "target_sha256": EXPECTED_SHA256,
        "target_path": "artifacts/node/115/hl-node",
        "coordinate_system": "original ELF virtual addresses; offsets below are body-relative",
        "fde": [hex(START), hex(END)],
        "file_offset": hex(image.offset(START)),
        "length": LENGTH,
        "target_body_sha256": digest(target),
        "conclusion": "The four residual non-relocation bytes are an independent-zeroing instruction-order/codegen-context difference, not a semantic mismatch.",
        "registered_window": {
            "id": window["id"],
            "registry": "research/byte-windows/dep-rust-core-02.json",
            "evidence": window["evidence"],
            "record_index": 105,
            "new_window_registered": False,
        },
        "current_object": {
            "packet": OPS_PACKET.name,
            "source": "src/bin/l1map_copies_string.rs",
            "source_sha256": digest((OPS_PACKET / "src/bin/l1map_copies_string.rs").read_bytes()),
            "specialization": "drop_in_place<BTreeMap<String, Option<(u64, u64, u64)>>>",
            "symbol": symbol,
            "body_sha256": digest(current_code),
            "linked_file_sha256": digest(current_file),
            "zero_block_hex": current_zero.hex(),
            "zero_block_instructions": zero_disassembly(current_zero),
            "exception_table": current_table.hex(),
            "difference_offsets": [hex(offset) for offset in current_differences],
            "non_relocation_difference_offsets": [],
            "relocations": current_relocations,
            "resolved_operands": operands,
            "metrics": {
                "raw_equal_bytes": LENGTH - len(current_differences),
                "non_relocation_equal_bytes": LENGTH - len(masks),
                "non_relocation_bytes": LENGTH - len(masks),
                "relocation_qualified_equal_bytes": LENGTH,
                "complete_relocation_qualified_match": True,
            },
        },
        "socket_addr_object": {
            "model": "model.rs",
            "model_sha256": digest(MODEL.read_bytes()),
            "link_stub": "stub.c",
            "link_stub_sha256": digest(STUB.read_bytes()),
            "symbol": "destroy",
            "symbol_address": hex(first["address"]),
            "body_sha256": digest(socket),
            "linked_file_sha256": digest(first["file_bytes"]),
            "two_linked_files_equal": True,
            "zero_block_hex": socket_zero.hex(),
            "zero_block_instructions": zero_disassembly(socket_zero),
            "difference_offsets": [hex(offset) for offset in socket_differences],
            "non_relocation_difference_offsets": [hex(offset) for offset in socket_non_relocation],
            "relocations": first["relocations"],
            "metrics": {
                "raw_equal_bytes": LENGTH - len(socket_differences),
                "non_relocation_equal_bytes": LENGTH - len(masks) - len(socket_non_relocation),
                "non_relocation_bytes": LENGTH - len(masks),
                "relocation_qualified_equal_bytes": LENGTH - len(socket_non_relocation),
                "complete_relocation_qualified_match": False,
            },
        },
        "static_convergence": {
            "effect_after_either_order": target_effect,
            "reason": "Both 32-bit XOR-zero instructions zero-extend into independent 64-bit registers and produce identical defined flags; AF is undefined after either.",
            "movzwl_leaves_flags_unchanged": True,
            "cmp_replaces_flags_before_jb": True,
            "first_downstream_r12_read": first_r12,
            "first_downstream_rax_read": first_rax,
            "downstream_identical_range": [hex(ZERO_END), hex(NEXT_RELOCATION)],
            "downstream_sha256": digest(downstream),
        },
        "negative_controls": {
            **negative_controls,
            "relocation_referent_mutation": {
                "original_slot": hex(original_slot),
                "mutated_slot": hex(mutated_slot),
                "resolver": "ops.insert.resolve on the mutated target body",
                "result": relocation_rejection,
            },
        },
        "layout_probe": {
            "source": "layout.rs",
            "source_sha256": digest(LAYOUT.read_bytes()),
            "compiled_metadata_only": True,
            "assertions": "Both value types are 32 bytes and need no drop; SocketAddr has alignment 4, Option<(u64,u64,u64)> has alignment 8",
        },
        "compiler": {
            "rustc": run(["rustc", "+1.95.0", "--version"]),
            "cc": run(["cc", "--version"]).splitlines()[0],
            "current_command": "CARGO_NET_OFFLINE=true cargo +1.95.0 build --release --locked --offline --bin l1map_copies_string (RUSTFLAGS=-Csymbol-mangling-version=v0 -Csave-temps)",
            "socket_command": "rustc +1.95.0 --crate-name map_drop --edition=2021 -C opt-level=3 -C overflow-checks=yes -C lto=thin -C codegen-units=1 -C link-arg=<stub.o> -C link-arg=-Wl,--emit-relocs model.rs -o <probe>",
            "probe_executed": False,
        },
        "tools": {
            "python": platform.python_version(),
            "platform": f"{platform.system()} {platform.machine()}",
            "capstone": capstone.__version__,
            "pyelftools": elftools.__version__,
        },
        "limitation": "The byte match does not uniquely identify the private source value type. Option<(u64,u64,u64)> and SocketAddr are non-dropping 32-byte layout stand-ins in these comparisons.",
        "execution": "No captured or generated executable was run. rustc, cargo and cc only compiled/linked static probes; all controls are static state-signature or ELF/x86 parser checks.",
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
        if not (observed == expected):
            raise AssertionError("fresh observations differ; use --record only after reviewing every difference")
    current = observed["current_object"]
    socket = observed["socket_addr_object"]
    print(json.dumps({
        "status": "recorded" if args.record else "verified",
        "target": observed["fde"],
        "current_zero_block": current["zero_block_hex"],
        "socket_zero_block": socket["zero_block_hex"],
        "current_non_relocation_differences": current["non_relocation_difference_offsets"],
        "socket_non_relocation_differences": socket["non_relocation_difference_offsets"],
        "complete_relocation_qualified_match": current["metrics"]["complete_relocation_qualified_match"],
        "negative_controls": len(observed["negative_controls"]),
        "new_window_registered": False,
        "executed_probe": False,
    }, indent=2))


if __name__ == "__main__":
    main()
