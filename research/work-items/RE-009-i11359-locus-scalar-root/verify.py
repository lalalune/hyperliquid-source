#!/usr/bin/env python3
"""Static target pins and corruption controls for the Locus scalar root rows."""

import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[3]
PACKET = ROOT / "research/work-items/RE-009-i11359-locus-scalar-root"
TARGET = ROOT / "artifacts/node/115/hl-node"
REFERENCE = ROOT / "research/work-items/RE-009-node115-hash-signature-tracker-root/reference.py"
REFERENCE_SHA256 = "a506be29cff87c47c46eb315dcb0b14bd8610af6aa59872c15b089674e147be6"
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import unwind_index
from fde_extents import eh_frame_records
from freeze_snapshot_115 import read_va, relative_relocations, rip_target


def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def number(text):
    return int(text, 16) if isinstance(text, str) else text


def file_offset(data, va, size=1):
    assert data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1
    phoff = struct.unpack_from("<Q", data, 0x20)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
    for index in range(phnum):
        at = phoff + index * phentsize
        kind, _, offset, virtual, _, file_size, _, _ = struct.unpack_from("<IIQQQQQQ", data, at)
        if kind == 1 and virtual <= va and va + size <= virtual + file_size:
            result = offset + va - virtual
            assert result + size <= len(data)
            return result
    raise AssertionError(f"unmapped ELF VA {va:#x}")


def authenticate(data, records):
    assert len(data) == records["target_bytes"]
    assert hashlib.sha256(data).hexdigest() == records["target_sha256"]


def indexed_spans(data):
    sections, header = unwind_index(data)
    _, frames = eh_frame_records(data, sections)
    indexed = {(row["start"], row["fde"]) for row in header}
    return [(row["start"], row["end"]) for row in frames
            if (row["start"], row["fde"]) in indexed]


def verify_pins(data, records, spans):
    owners = {}
    for start, row in records["owners"].items():
        start, end = number(start), number(row["end"])
        assert (start, end) in spans, f"missing indexed FDE {start:#x}..{end:#x}"
        owners[start] = end
    for pin in records["pins"]:
        va, owner = number(pin["va"]), number(pin["owner"])
        raw = bytes.fromhex(pin["hex"])
        assert owner <= va and va + len(raw) <= owners[owner], pin
        offset = file_offset(data, va, len(raw))
        assert data[offset:offset + len(raw)] == raw, pin
        assert read_va(data, va, len(raw)) == raw, pin
    return len(records["pins"])


def verify_calls(data, records):
    for call in records["calls"]:
        va, target = number(call["va"]), number(call["target"])
        assert rip_target(data, va, b"\xe8", 5) == target, call
    return len(records["calls"])


def verify_schema(data, records):
    table_record = records["chain_table"]
    site, table = number(table_record["rip_site"]), number(table_record["table"])
    assert rip_target(data, site, bytes.fromhex("488d0d"), 7) == table
    for entry in table_record["entries"]:
        tag, site = entry["tag"], number(entry["site"])
        displacement = int.from_bytes(read_va(data, table + tag * 4, 4), "little", signed=True)
        assert table + displacement == site, entry
        literal = entry["name"].encode()
        address = rip_target(data, site, bytes.fromhex("488d35"), 7)
        assert read_va(data, address, len(literal)) == literal, entry
    for entry in records["hcm_literals"]:
        literal = entry["name"].encode()
        address = rip_target(data, number(entry["site"]), bytes.fromhex("488d35"), 7)
        assert read_va(data, address, len(literal)) == literal, entry
    indirect = records["hcm_qword_indirect"]
    site, slot = number(indirect["site"]), number(indirect["slot"])
    assert rip_target(data, site, b"\xff\x15", 6) == slot
    assert relative_relocations(data)[slot] == number(indirect["target"])
    return len(table_record["entries"]) + len(records["hcm_literals"]) + 1


def must_fail(operation, label):
    try:
        operation()
    except (AssertionError, KeyError, ValueError, struct.error):
        return
    raise AssertionError(f"control was not rejected: {label}")


def load_reference():
    assert hashlib.sha256(REFERENCE.read_bytes()).hexdigest() == REFERENCE_SHA256
    spec = importlib.util.spec_from_file_location("node115_locus_oracle_reference", REFERENCE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.self_test() == 6
    return module


def oracle_values(module, fields):
    assert len(fields) == 9
    chn, pdl, hcm = (int(fields[index]) for index in (1, 2, 3))
    pmu = int(fields[4], 16)
    assert 0 <= chn <= 3 and 0 <= pdl <= 1 and 0 <= hcm <= 2 and 0 <= pmu < 1 << 64
    return [
        module.blake3(bytes([chn])).hex(),
        module.blake3(bytes([pdl])).hex(),
        module.blake3(hcm.to_bytes(8, "little")).hex(),
        module.blake3(pmu.to_bytes(8, "little")).hex(),
    ]


def verify_oracle(module):
    rows = [line.split("\t") for line in (PACKET / "oracle.tsv").read_text().splitlines() if line]
    assert len(rows) == 13 and len({row[0] for row in rows}) == 13
    for row in rows:
        assert row[5:9] == oracle_values(module, row), row[0]
    mutations = 0
    for row in rows:
        for column in range(5, 9):
            changed = row.copy()
            old = changed[column]
            changed[column] = old[:-1] + ("0" if old[-1] != "0" else "1")
            must_fail(lambda changed=changed: (
                changed[5:9] == oracle_values(module, changed)
            ) or (_ for _ in ()).throw(AssertionError(changed[0])), f"oracle {row[0]} column {column}")
            mutations += 1
    return len(rows), mutations


def main():
    records = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_216_2234)
    data = TARGET.read_bytes()
    authenticate(data, records)
    spans = indexed_spans(data)
    pins = verify_pins(data, records, spans)
    calls = verify_calls(data, records)
    schema = verify_schema(data, records)
    print(f"PASS: node #115 SHA-256 {records['target_sha256']}")
    print(f"PASS: {len(records['owners'])} indexed FDE owners; {pins} exact instruction pins; "
          f"{calls} direct calls; {schema} enum/literal/indirect bindings")

    target_mutations = 0
    for pin in records["pins"]:
        va = number(pin["va"])
        changed = bytearray(data)
        changed[file_offset(data, va)] ^= 1
        must_fail(lambda changed=changed: verify_pins(changed, records, spans), f"pin {pin['va']}")
        target_mutations += 1
    for call in records["calls"]:
        va = number(call["va"])
        changed = bytearray(data)
        changed[file_offset(data, va)] = 0
        must_fail(lambda changed=changed: verify_calls(changed, records), f"call {call['va']}")
        target_mutations += 1
    must_fail(lambda: authenticate(data[:-1], records), "truncated target")
    changed = bytearray(data)
    changed[0] ^= 1
    must_fail(lambda: authenticate(changed, records), "wrong target identity")
    print(f"PASS: {target_mutations} changed native call/instruction bytes and 2 identity controls rejected")

    reference = load_reference()
    rows, oracle_mutations = verify_oracle(reference)
    print(f"PASS: independent pure-Python BLAKE3 passed 6 published vectors; "
          f"{rows} oracle rows / {rows * 4} exact digests; {oracle_mutations} digest mutations rejected")
    print("STATIC ONLY: no captured code executed; no complete Locus slot, Exchange root, or sync gate claimed")


if __name__ == "__main__":
    main()
