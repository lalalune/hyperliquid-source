#!/usr/bin/env python3
"""Static focused CFG/FDE/object comparator for the two #115 bind polls."""
from collections import Counter
from io import BytesIO
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

from elftools.elf.elffile import ELFFile

ROOT = next(path for path in Path(__file__).resolve().parents
            if (path / "artifacts/node/115/hl-node").is_file())
NATIVE = ROOT / "artifacts/node/115/hl-node"
INSN = re.compile(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)\s*([a-z][a-z0-9.]*)\s*(.*)$")
HEX = re.compile(r"^(?:0x)?([0-9a-f]+)(?:\s|$)")
BRANCHES = {"jmp", "ja", "jae", "jb", "jbe", "jc", "jcxz", "jecxz", "jrcxz", "je", "jg", "jge", "jl", "jle", "jna", "jnae", "jnb", "jnbe", "jnc", "jne", "jng", "jnge", "jnl", "jnle", "jno", "jnp", "jns", "jnz", "jo", "jp", "jpe", "jpo", "js", "jz", "loop", "loope", "loopne", "loopnz", "loopz"}


class ElfView:
    def __init__(self, path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        self.elf = ELFFile(BytesIO(self.data))
        self.loads = [s for s in self.elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        self.relocations = {}
        for section in self.elf.iter_sections():
            if section["sh_type"] not in ("SHT_RELA", "SHT_REL"):
                continue
            symbols = self.elf.get_section(section["sh_link"]) if section["sh_link"] else None
            for relocation in section.iter_relocations():
                slot = relocation["r_offset"]
                kind = relocation["r_info_type"]
                if kind == 8 and relocation.is_RELA():
                    self.relocations[slot] = (relocation["r_addend"], None)
                elif symbols is not None and relocation["r_info_sym"]:
                    symbol = symbols.get_symbol(relocation["r_info_sym"])
                    self.relocations[slot] = (None, symbol.name)

    def resolve(self, address):
        if address in self.relocations:
            return self.relocations[address]
        value = struct.unpack("<Q", self.read(address, 8))[0]
        return (value if value else None, None)

    def read(self, address, size):
        for segment in self.loads:
            start = segment["p_vaddr"]
            if start <= address and address + size <= start + segment["p_filesz"]:
                offset = segment["p_offset"] + address - start
                return self.data[offset:offset + size]
        raise ValueError(f"unmapped virtual range {address:#x}+{size:#x} in {self.path}")

    def fde(self, pc):
        dwarf = self.elf.get_dwarf_info()
        rows = [entry for entry in dwarf.EH_CFI_entries()
                if type(entry).__name__ == "FDE" and entry.header.initial_location == pc]
        if len(rows) != 1:
            raise ValueError(f"FDEs at {pc:#x}: {len(rows)}")
        row = rows[0]
        return {
            "start": row.header.initial_location,
            "size": row.header.address_range,
            "cie_offset": row.cie.offset,
            "fde_offset": row.offset,
            "lsda": row.lsda_pointer,
        }


def instructions(path):
    result = []
    for line in Path(path).read_text().splitlines():
        match = INSN.match(line)
        if not match:
            continue
        pc, _, mnemonic, operands = match.groups()
        comment = None
        if "#" in operands:
            operands, comment = operands.split("#", 1)
        result.append({
            "pc": int(pc, 16), "mnemonic": mnemonic,
            "operands": operands.strip(), "comment": comment.strip() if comment else None,
        })
    if not result:
        raise ValueError(f"no instructions in {path}")
    return result


def target(insn):
    match = HEX.match(insn["operands"])
    return int(match.group(1), 16) if match else None


def symbols(binary):
    output = subprocess.run(["nm", "-anC", str(binary)], text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout
    table = {}
    for line in output.splitlines():
        match = re.match(r"^([0-9a-f]+)\s+\w\s+(.*)$", line)
        if match:
            table[int(match.group(1), 16)] = match.group(2)
    return table


def lsda(elf, pointer):
    if pointer is None:
        return None
    data = elf.read(pointer, 4096)
    cursor = 0

    def byte():
        nonlocal cursor
        value = data[cursor]
        cursor += 1
        return value

    def uleb():
        nonlocal cursor
        value = shift = 0
        while True:
            part = byte()
            value |= (part & 0x7f) << shift
            if not part & 0x80:
                return value
            shift += 7

    def sleb():
        nonlocal cursor
        value = shift = 0
        while True:
            part = byte()
            value |= (part & 0x7f) << shift
            shift += 7
            if not part & 0x80:
                if part & 0x40:
                    value |= -(1 << shift)
                return value

    def encoded(encoding):
        nonlocal cursor
        if encoding == 0xff:
            return None
        if encoding & 0x0f == 0x01:
            return uleb()
        if encoding & 0x0f == 0x03:
            value = struct.unpack_from("<I", data, cursor)[0]
            cursor += 4
            return value
        if encoding & 0x0f == 0x04:
            value = struct.unpack_from("<i", data, cursor)[0]
            cursor += 4
            return value
        raise ValueError(f"unsupported LSDA encoding {encoding:#x}")

    start_encoding = byte()
    encoded(start_encoding)
    type_encoding = byte()
    type_base = None
    if type_encoding != 0xff:
        type_base = pointer + cursor + uleb()
    call_encoding = byte()
    call_length = uleb()
    call_start = cursor
    call_end = call_start + call_length
    calls = []
    while cursor < call_end:
        at, length, landing, action = (encoded(call_encoding) for _ in range(4))
        calls.append({"start": at, "length": length, "landing_pad": landing, "action": action})
    action_start = cursor
    actions = []
    visited = set()
    for call in calls:
        action = call["action"]
        while action:
            offset = action - 1
            if offset in visited:
                break
            visited.add(offset)
            cursor = action_start + offset
            type_filter = sleb()
            next_offset = sleb()
            actions.append({"offset": offset, "type_filter": type_filter, "next_offset": next_offset})
            action = offset + next_offset if next_offset else 0
    used_end = max([call_end] + [action_start + row["offset"] + 2 for row in actions])
    raw = data[:used_end]
    return {
        "pointer": pointer, "start_encoding": start_encoding,
        "type_encoding": type_encoding, "type_base": type_base,
        "call_site_encoding": call_encoding, "call_sites": calls,
        "actions": actions, "used_sha256": hashlib.sha256(raw).hexdigest(),
        "used_hex": raw.hex(),
    }


def analyze(label, asm_path, binary, start, size, relocations=None):
    elf = ElfView(binary)
    rows = instructions(asm_path)
    end = start + size
    by_pc = {row["pc"]: row for row in rows}
    leaders = {start}
    direct_branches = []
    calls = []
    table_sites = []
    last_rip = {}
    names = symbols(binary)
    frame = None
    for index, row in enumerate(rows):
        pc, mnemonic, operands = row["pc"], row["mnemonic"], row["operands"]
        if frame is None and mnemonic == "sub" and operands.startswith("rsp,"):
            frame = int(operands.split(",", 1)[1], 0)
        lea = re.match(r"(\w+),\[rip[+-]", operands)
        if mnemonic == "lea" and lea and row["comment"]:
            address = HEX.match(row["comment"])
            if address:
                last_rip[lea.group(1)] = (int(address.group(1), 16), pc)
        table = re.match(r"\w+,DWORD PTR \[(\w+)\+\w+\*4\]", operands)
        if mnemonic == "movsxd" and table and table.group(1) in last_rip:
            base, lea_pc = last_rip[table.group(1)]
            table_sites.append({"pc": pc, "lea_pc": lea_pc, "table": base})
        if mnemonic in BRANCHES:
            destination = target(row)
            direct_branches.append({"pc": pc, "mnemonic": mnemonic, "target": destination})
            if destination is not None and start <= destination < end:
                leaders.add(destination)
            if index + 1 < len(rows):
                leaders.add(rows[index + 1]["pc"])
        if mnemonic == "call":
            item = {"pc": pc, "offset": pc - start}
            destination = target(row)
            if destination is not None:
                item.update(kind="direct", target=destination,
                            symbol=names.get(destination))
            elif "QWORD PTR [rip" in operands and row["comment"]:
                address = HEX.match(row["comment"])
                if address:
                    slot = int(address.group(1), 16)
                    resolved, import_name = elf.resolve(slot)
                    item.update(kind="got", got=slot, target=resolved,
                                symbol=import_name or (names.get(resolved) if resolved else None))
                else:
                    item["kind"] = "indirect"
            else:
                item.update(kind="register", operands=operands)
            if relocations is not None:
                for relocation_offset in (item["offset"] + 1, item["offset"] + 2):
                    match = next((row for row in relocations
                                  if row["offset"] == relocation_offset), None)
                    if match:
                        item["object_symbol"] = match["symbol"]
                        item["object_relocation"] = match["kind"]
                        break
            calls.append(item)
    for row in table_sites:
        base = row["table"]
        next_base = min((other["table"] for other in table_sites
                         if other["table"] > base), default=base + 128)
        entries = []
        for entry_index in range(min(32, (next_base - base) // 4)):
            displacement = struct.unpack("<i", elf.read(base + 4 * entry_index, 4))[0]
            destination = base + displacement
            if not start <= destination < end:
                break
            entries.append(destination)
        if not entries:
            raise ValueError(f"empty switch table at {base:#x}")
        row["targets"] = entries
        leaders.update(entries)
    ordered_leaders = sorted(at for at in leaders if start <= at < end and at in by_pc)
    fde = elf.fde(start)
    assert fde["size"] == size
    result = {
        "label": label, "start": start, "size": size,
        "sha256": hashlib.sha256(elf.read(start, size)).hexdigest(),
        "instruction_count": len(rows), "frame": frame,
        "basic_block_count": len(ordered_leaders),
        "basic_blocks": [at - start for at in ordered_leaders],
        "direct_branches": [{**row, "pc": row["pc"] - start,
                             "target": row["target"] - start if row["target"] is not None and start <= row["target"] < end else row["target"]}
                            for row in direct_branches],
        "switch_tables": [{**row, "pc": row["pc"] - start, "lea_pc": row["lea_pc"] - start,
                           "targets": [at - start for at in row["targets"]]}
                          for row in table_sites],
        "calls": [{**row, "pc": row["pc"] - start} for row in calls],
        "mnemonics": dict(sorted(Counter(row["mnemonic"] for row in rows).items())),
        "fde": fde, "lsda": lsda(elf, fde["lsda"]),
    }
    if relocations is not None:
        kinds = {2: "PC32", 4: "PLT32", 9: "GOTPCREL"}
        result["relocations"] = [{**row, "kind_name": kinds.get(row["kind"], str(row["kind"]))}
                                 for row in relocations]
        result["relocation_kinds"] = dict(Counter(row["kind_name"] for row in result["relocations"]))
    return result


def main():
    directory = Path(sys.argv[1]).resolve()
    output = Path(sys.argv[2]).resolve()
    summary = json.loads((directory / "summary.json").read_text())
    start, size = summary["linked_start"], summary["linked_size"]
    linked = Path(summary["object"]).parents[1] / "listen-bind"
    result = {
        "target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        "candidate": analyze("candidate", directory / "source-linked.asm", linked,
                             start, size, summary["relocations"]),
        "native": {},
        "extent_status": {},
    }
    for label in ("A", "B"):
        native = summary["native"][label]
        result["native"][label] = analyze(label, directory / f"native-{label}.asm", NATIVE,
                                          native["start"], native["size"])
        result["extent_status"][label] = ("extent-mismatch" if size != native["size"]
                                          else "requires-independent-relocation-validation")
    output.write_text(json.dumps(result, indent=2) + "\n")
    for row in [result["candidate"], *result["native"].values()]:
        print(row["label"], "size", row["size"], "sha256", row["sha256"],
              "instructions", row["instruction_count"], "blocks", row["basic_block_count"],
              "frame", row["frame"], "switches", len(row["switch_tables"]),
              "calls", len(row["calls"]), "FDE", row["fde"],
              "LSDA calls", None if row["lsda"] is None else len(row["lsda"]["call_sites"]))
    print(json.dumps(result["extent_status"], indent=2))


if __name__ == "__main__":
    main()
