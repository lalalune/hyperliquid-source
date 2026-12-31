"""Reproduce the restore wrapper's placement without reading its displacement fields."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import abci_state_read115 as elf
from byte_progress import compare, digest, require

START = 0x564A680
END = 0x564A6E5
MESSAGE = b"called `Result::unwrap()` on an `Err` value"


def _strict_object_pairs_221_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def bindings(data):
    rows = elf.sections(data)

    def read(va, size):
        require(va + size <= START or va >= END, "circular placement")
        return elf.read_va(data, rows, va, size)

    def relative(pc, opcode):
        prefix = bytes.fromhex(opcode)
        raw = read(pc, len(prefix) + 4)
        require(raw.startswith(prefix), hex(pc))
        return pc + len(raw) + struct.unpack("<i", raw[-4:])[0]

    rela = elf.one_section(rows, ".rela.dyn")
    pointers = {addr: value for addr, info, value in
                struct.iter_unpack("<QQq", read(rela["address"], rela["size"])) if info == 8}

    def location(path, line, column):
        # Resolve the full Location tuple, including the relocated file pointer.
        tail = struct.pack("<QII", len(path), line, column)
        matches = [slot for slot, va in pointers.items()
                   if 0x430400 <= va < 0xB9EA40 and read(va, len(path)) == path
                   and read(slot + 8, 16) == tail]
        require(len(matches) == 1, f"ambiguous Location {path!r}")
        return matches[0]

    reader_site = location(b"l1/src/abci/state.rs", 102, 40)
    require(relative(0x2AE4F04, "488d15") == relative(0x2CDF000, "488d15") == reader_site,
            "reader Location")
    reader = relative(0x2AE4F0B, "e8")
    require(reader == relative(0x2CDF007, "e8"), "reader disagreement")

    # Two distinct freeze-height FDEs use the same error diagnostic and cleanup.
    def diagnostic(base):
        return dict(message=relative(base, "488d3d"), debug=relative(base + 7, "488d0d"),
                    unwrap_failed=relative(base + 0x1f, "ff15"),
                    resume=relative(base + 0x100, "e8"),
                    panic_in_cleanup=relative(base + 0x166, "ff15"))

    refs = diagnostic(0x5485E13)
    require(refs == diagnostic(0x5486333), "diagnostic disagreement")
    require(read(refs["message"], len(MESSAGE)) == MESSAGE, "unwrap literal")
    table = refs["debug"]
    require(read(table + 8, 16) == struct.pack("<QQ", 8, 8), "error size/alignment")
    resolved = {key: pointers[refs[key]] for key in ("unwrap_failed", "panic_in_cleanup")}
    resolved.update(drop=pointers[table], fmt=pointers[table + 24])
    refs.update(reader_site=reader_site, reader=reader,
                unwrap_site=location(b"node/src/hl_node.rs", 346, 66))
    return refs, resolved


def place(source, relocs, refs):
    body = bytearray(source)
    require(len(body) == END - START, "source extent")
    require(len(relocs) == len(refs) and {r["role"] for r in relocs} == refs.keys(),
            "incomplete bindings")
    previous = 0
    for row in relocs:
        offset, role = row["offset"], row["role"]
        kind = {"reader": 4, "resume": 4, "unwrap_failed": 9, "panic_in_cleanup": 9}.get(role, 2)
        require(previous <= offset <= len(body) - 4 and row["width"] == 4 and
                row["kind"] == kind and row["addend"] == -4 and
                body[offset:offset+4] == bytes(4), "unexpected RELA")
        struct.pack_into("<i", body, offset, refs[role] + row["addend"] - (START + offset))
        previous = offset + 4
    return bytes(body)


def reproduce(source, relocs):
    data = elf.TARGET.read_bytes()
    elf.authenticate(data)
    refs, resolved = bindings(data)
    linked = place(source, relocs, refs)
    # First access to the held-out function, after predicting the entire body.
    fdes, _ = elf.selected_fdes(data, elf.sections(data))
    fde, = [r for r in fdes if int(r["start_va"], 16) == START]
    target = bytes.fromhex(fde["body_hex"])
    result = compare(source, target, relocs)
    require(result["relocation_qualified"] and linked == target, "placement mismatch")
    return dict(target_sha256=elf.TARGET_SHA256, start=START, end=END, fde=fde["fde_va"],
                source_sha256=digest(source), relocations=relocs, bindings=refs,
                resolved=resolved, unplaced=result, linked_sha256=digest(linked),
                placed=compare(linked, target, [])), linked


def verify():
    records = json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_221_0104)
    actual, linked = reproduce((HERE / "source.bin").read_bytes(), records["relocations"])
    require(actual == records and linked == (HERE / "linked.bin").read_bytes(), "packet drift")
    print("RE-009-node115-abci-restore-placement", elf.TARGET_SHA256)
    print("0x564a680..0x564a6e5", actual["fde"], "8 RELA",
          actual["unplaced"]["raw_equal_bytes"], "raw before,", len(linked), "raw after")


if __name__ == "__main__":
    verify()
