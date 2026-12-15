#!/usr/bin/env python3
"""Record the node115 tag-4/tag-5 bridge caller source spans; never execute the target."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_MEM, __version__ as CAPSTONE_VERSION
from capstone.x86_const import X86_REG_RSP

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
FUNCTIONS = (0x44D69F0, 0x44D7210)
OUTER_HELPER = 0x4526E40
OUTER_SLOT = 0x64EAAE8
CONSTRUCTOR = 0x4526230
CONSTRUCTOR_SLOT = 0x64EAB68

# Observed source-to-stack copies in the tag-5 constructor record. The first
# two columns are input and record offsets; the third is the byte count.
TAG5_SPANS = (
    (0x58, 0x01, 16, 0x44D72B5, 0x44D72BA),
    (0x68, 0x11, 4, 0x44D72AD, 0x44D72B1),
    (0x6C, 0x15, 16, 0x44D72BF, 0x44D72C4),
    (0x7C, 0x25, 4, 0x44D72CA, 0x44D72CD),
    (0x00, 0x30, 8, 0x44D7227, 0x44D72D1),
    (0x08, 0x38, 8, 0x44D722A, 0x44D72D6),
)
TAG4_SPANS = (
    # Destination offsets are relative to the post-prologue RSP. The stores
    # are not a contiguous copy into the buffer passed at RSP+0x1d0.
    (0x00, 0x1D0, 16, 0x44D6A71, 0x44D6A7B),
    (0x10, 0x1E0, 16, 0x44D6A76, 0x44D6A83),
    (0x20, 0x230, 16, 0x44D6A8B, 0x44D6AB4),
    (0x30, 0x240, 16, 0x44D6A91, 0x44D6ABD),
    (0x40, 0x210, 16, 0x44D6A97, 0x44D6AA2),
    (0x50, 0x220, 16, 0x44D6A9D, 0x44D6AAB),
    (0x60, 0x250, 8, 0x44D6AC5, 0x44D6AC9),
)



class EvidenceError(ValueError):
    """An input record is not spelled exactly as the #115 index model requires."""


def _exact_int(value, what, lo=0, hi=None):
    if type(value) is not int:
        raise EvidenceError(f"{what} is not an exact integer record")
    if value < lo:
        raise EvidenceError(f"{what} is below its exact record range")
    if hi is not None and value > hi:
        raise EvidenceError(f"{what} is above its exact record range")
    return value


def _exact_str(value, what, nonempty=False):
    if type(value) is not str or (nonempty and not value):
        raise EvidenceError(f"{what} is not an exact string record")
    return value


def _exact_bytes(value, what):
    if type(value) is not bytes:
        raise EvidenceError(f"{what} is not an exact bytes record")
    return value


def _exact_hex(value, what, chars=None):
    if type(value) is not str or len(value) % 2 or any(c not in "0123456789abcdef" for c in value):
        raise EvidenceError(f"{what} is not an exact hex record")
    if chars is not None and len(value) != chars:
        raise EvidenceError(f"{what} is not an exact {chars}-hex record")
    return value


def _exact_va_text(value, what):
    if type(value) is not str or not value.startswith("0x") or len(value) < 3 or any(
            c not in "0123456789abcdef" for c in value[2:]):
        raise EvidenceError(f"{what} is not an exact address record")
    return value


def _exact_path(value, what):
    # Path() itself returns the platform's concrete subclass (PosixPath or
    # WindowsPath); that concrete type is the exact record, and any further
    # subclass is not.
    if type(value) is not type(Path()):
        raise EvidenceError(f"{what} is not an exact Path record")
    return value


def _section_snapshot(row):
    if type(row) is not dict:
        raise EvidenceError("section row is not an exact dict record")
    for key in ("name", "offset", "size"):
        if key not in row:
            raise EvidenceError(f"section row is missing its {key} record")
    if not set(row) <= {"name", "offset", "size", "address", "type", "flags"}:
        raise EvidenceError("section row keys are not the exact section record")
    _exact_str(row["name"], "section name", nonempty=True)
    _exact_int(row["offset"], "section offset")
    _exact_int(row["size"], "section size")
    for key in ("address", "type", "flags"):
        if key in row:
            _exact_int(row[key], f"section {key}")
    return row


def _sections_snapshot(rows):
    if type(rows) is not list:
        raise EvidenceError("section rows are not an exact list record")
    for row in rows:
        _section_snapshot(row)
    return rows


def _fdes_snapshot(fdes):
    if type(fdes) is not list:
        raise EvidenceError("FDE rows are not an exact list record")
    seen = set()
    for row in fdes:
        if type(row) is not dict or "start" not in row or "end" not in row:
            raise EvidenceError("FDE row is not an exact record")
        _exact_int(row["start"], "FDE start")
        _exact_int(row["end"], "FDE end")
        if row["end"] <= row["start"]:
            raise EvidenceError("FDE end does not follow its exact start record")
        if row["start"] in seen:
            raise EvidenceError("duplicate FDE start record")
        seen.add(row["start"])
    return fdes


def _insn_snapshot(insn):
    _exact_int(insn.address, "instruction address")
    _exact_int(insn.size, "instruction size", 1)
    _exact_bytes(insn.bytes, "instruction bytes")
    if len(insn.bytes) != insn.size:
        raise EvidenceError("instruction byte count does not match its exact size record")
    _exact_str(insn.mnemonic, "instruction mnemonic", nonempty=True)
    _exact_str(insn.op_str, "instruction operands")
    return insn


def _result_snapshot(result):
    if type(result) is not dict:
        raise EvidenceError("result is not an exact dict record")
    expected = {"target", "analysis", "outer_helper", "tag4_preparer", "tag4_followup_helper",
                "tagged_constructor", "functions", "instructions", "source_spans"}
    if set(result) != expected:
        raise EvidenceError("result keys are not the exact packet record")
    target = result["target"]
    if type(target) is not dict or set(target) != {"path", "size", "sha256"}:
        raise EvidenceError("target record is not exact")
    _exact_str(target["path"], "target path", nonempty=True)
    _exact_int(target["size"], "target size")
    _exact_hex(target["sha256"], "target sha256", 64)
    analysis = result["analysis"]
    if type(analysis) is not dict or set(analysis) != {"decoder", "version", "coordinates", "execution"}:
        raise EvidenceError("analysis record is not exact")
    for key in analysis:
        _exact_str(analysis[key], f"analysis {key}", nonempty=True)
    for name, keys in (("outer_helper", {"slot", "relocation_type", "symbol_index", "target"}),
                       ("tagged_constructor", {"slot", "relocation_type", "symbol_index", "target"}),
                       ("tag4_preparer", {"slot", "relocation_type", "symbol_index", "target", "call_site"})):
        rec = result[name]
        if type(rec) is not dict or set(rec) != keys:
            raise EvidenceError(f"{name} record is not exact")
        _exact_va_text(rec["slot"], f"{name} slot")
        _exact_va_text(rec["target"], f"{name} target")
        _exact_int(rec["relocation_type"], f"{name} relocation type")
        _exact_int(rec["symbol_index"], f"{name} symbol index")
        if "call_site" in keys:
            _exact_va_text(rec["call_site"], f"{name} call site")
    follow = result["tag4_followup_helper"]
    if type(follow) is not dict or set(follow) != {"target", "call_site", "arguments"}:
        raise EvidenceError("tag4_followup_helper record is not exact")
    _exact_va_text(follow["target"], "followup target")
    _exact_va_text(follow["call_site"], "followup call site")
    if type(follow["arguments"]) is not list:
        raise EvidenceError("followup arguments are not an exact list record")
    for arg in follow["arguments"]:
        _exact_str(arg, "followup argument", nonempty=True)
    if type(result["functions"]) is not list:
        raise EvidenceError("functions are not an exact list record")
    for row in result["functions"]:
        if type(row) is not tuple or len(row) != 6:
            raise EvidenceError("function row is not an exact record")
        start, end, size, count, offset, digest = row
        _exact_int(start, "function start")
        _exact_int(end, "function end")
        if end <= start:
            raise EvidenceError("function end does not follow its exact start record")
        _exact_int(size, "function size", 1)
        if size != end - start:
            raise EvidenceError("function size does not match its exact start/end record")
        _exact_int(count, "function instruction count", 1)
        _exact_int(offset, "function file offset")
        _exact_hex(digest, "function sha256", 64)
    if type(result["instructions"]) is not list:
        raise EvidenceError("instructions are not an exact list record")
    for row in result["instructions"]:
        if type(row) is not tuple or len(row) != 6:
            raise EvidenceError("instruction row is not an exact record")
        va, owner, size, raw, mnemonic, op_str = row
        _exact_int(va, "instruction va")
        _exact_int(owner, "instruction owner")
        _exact_int(size, "instruction size", 1)
        _exact_hex(raw, "instruction bytes")
        if len(raw) != 2 * size:
            raise EvidenceError("instruction hex does not match its exact size record")
        _exact_str(mnemonic, "instruction mnemonic", nonempty=True)
        _exact_str(op_str, "instruction operands")
    if type(result["source_spans"]) is not list:
        raise EvidenceError("source spans are not an exact list record")
    for row in result["source_spans"]:
        if type(row) is not tuple or len(row) != 8:
            raise EvidenceError("source span row is not an exact record")
        variant, src_text, dst_text, size, load_va, load_bytes, store_va, store_bytes = row
        if type(variant) is not str or variant not in ("tag4", "tag5"):
            raise EvidenceError("span variant is not an exact record")
        for text, what in ((src_text, "span source"), (dst_text, "span destination")):
            _exact_str(text, what, nonempty=True)
            base, sep, off = text.partition("+0x")
            if not sep or base not in ("r8", "rsp", "tag5_record") or not off or any(
                    c not in "0123456789abcdef" for c in off):
                raise EvidenceError(f"{what} is not an exact span record")
        _exact_int(size, "span size", 1)
        _exact_int(load_va, "span load va")
        _exact_int(store_va, "span store va")
        _exact_hex(load_bytes, "span load bytes")
        _exact_hex(store_bytes, "span store bytes")
        if not load_bytes or not store_bytes:
            raise EvidenceError("span bytes are not exact records")
    return result

def require(ok: bool, message: str) -> None:
    if type(ok) is not bool:
        raise EvidenceError("require condition is not an exact bool record")
    _exact_str(message, "require message")
    if not ok:
        raise ValueError(message)


def section_by_name(rows: list[dict], name: str) -> dict:
    _sections_snapshot(rows)
    _exact_str(name, "section name", nonempty=True)
    found = [row for row in rows if row["name"] == name]
    require(len(found) == 1, f"expected one {name} section")
    return found[0]


def relative_relocations(data: bytes, rows: list[dict]) -> dict[int, tuple[int, int, int]]:
    _exact_bytes(data, "binary data")
    rela = section_by_name(rows, ".rela.dyn")
    require(rela["size"] % 24 == 0, "malformed .rela.dyn size")
    if rela["offset"] + rela["size"] > len(data):
        raise EvidenceError(".rela.dyn extends past the exact binary record")
    result = {}
    for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
        slot, info, addend = struct.unpack_from("<QQq", data, off)
        if slot in result:
            raise EvidenceError("duplicate relocation slot record")
        result[slot] = (info >> 32, info & 0xFFFFFFFF, addend)
    return result


def collect(binary: Path) -> dict:
    _exact_path(binary, "binary")
    try:
        data = binary.read_bytes()
    except OSError as exc:
        raise EvidenceError(f"binary record is not readable: {exc}") from exc
    _exact_bytes(data, "binary data")
    require(len(data) == TARGET_SIZE, "unexpected target size")
    digest = hashlib.sha256(data).hexdigest()
    require(digest == TARGET_SHA256, "node115 artifact digest mismatch")
    require(CAPSTONE_VERSION == "5.0.7", f"expected Capstone 5.0.7, got {CAPSTONE_VERSION}")
    rows = _sections_snapshot(sections(data))
    text = section_by_name(rows, ".text")
    if "address" not in text:
        raise EvidenceError(".text row is missing its address record")
    _, fdes = eh_frame_records(data, rows)
    _fdes_snapshot(fdes)
    by_start = {row["start"]: row for row in fdes}
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    functions, instructions = [], []
    decoded_by_va = {}
    for start in FUNCTIONS:
        require(start in by_start, f"missing FDE at {start:#x}")
        fde = by_start[start]
        end = fde["end"]
        offset = text["offset"] + start - text["address"]
        if offset < 0 or offset + end - start > len(data):
            raise EvidenceError(f"FDE at {start:#x} extends past the exact binary record")
        body = data[offset:offset + end - start]
        insns = [_insn_snapshot(insn) for insn in md.disasm(body, start)]
        require(insns and insns[0].address == start, f"no decode at {start:#x}")
        require(insns[-1].address + insns[-1].size == end, f"decode does not reach FDE end {end:#x}")
        cursor = start
        for insn in insns:
            require(insn.address == cursor, f"decode gap at {cursor:#x}")
            cursor += insn.size
            decoded_by_va[insn.address] = insn
            instructions.append((insn.address, start, insn.size, insn.bytes.hex(), insn.mnemonic, insn.op_str))
        functions.append((start, end, len(body), len(insns), offset,
                          hashlib.sha256(body).hexdigest()))

    # Both tagged callers place their distinct tag byte and call the same
    # relocated outer bridge helper with a local record.
    expected_anchors = {
        0x44D6AD6: ("lea", "rsi, [rsp + 0x1d0]"),
        0x44D6ADE: ("call", "qword ptr [rip + 0x20121d4]"),
        0x44D6D2E: ("call", "0x46e1cb0"),
        0x44D6CC2: ("mov", "byte ptr [rsp + 0x10], 4"),
        0x44D6CD8: ("call", "qword ptr [rip + 0x2013e0a]"),
        0x44D72DB: ("mov", "byte ptr [rsp], 5"),
        0x44D72ED: ("call", "qword ptr [rip + 0x20137f5]"),
    }
    for va, expected in expected_anchors.items():
        insn = decoded_by_va.get(va)
        require(insn is not None and (insn.mnemonic, insn.op_str) == expected,
                f"changed caller anchor at {va:#x}")
    relocs = relative_relocations(data, rows)
    require(relocs.get(0x64E8CB8) == (0, 8, 0x364CC80),
            "tag-4 preparatory helper relocation changed")
    require(relocs.get(OUTER_SLOT) == (0, 8, OUTER_HELPER), "outer helper relocation changed")
    require(relocs.get(CONSTRUCTOR_SLOT) == (0, 8, CONSTRUCTOR), "tagged constructor relocation changed")

    span_facts = []
    for variant, spans in (("tag4", TAG4_SPANS), ("tag5", TAG5_SPANS)):
        for src, dst, size, load_va, store_va in spans:
            require(load_va in decoded_by_va, f"missing {variant} source instruction {load_va:#x}")
            require(store_va in decoded_by_va, f"missing {variant} destination instruction {store_va:#x}")
            store = decoded_by_va[store_va]
            if type(store.operands) is not list or not store.operands:
                raise EvidenceError(f"changed {variant} stack destination at {store_va:#x}")
            _exact_int(store.operands[0].type, "store operand type")
            require(store.operands and store.operands[0].type == CS_OP_MEM and
                    store.operands[0].mem.base == X86_REG_RSP and store.operands[0].mem.disp == dst,
                    f"changed {variant} stack destination at {store_va:#x}")
            span_facts.append((variant, f"r8+{src:#x}",
                               f"{'rsp' if variant == 'tag4' else 'tag5_record'}+{dst:#x}",
                               size, load_va, decoded_by_va[load_va].bytes.hex(),
                               store_va, decoded_by_va[store_va].bytes.hex()))
    return {
        "target": {"path": str(binary.relative_to(ROOT)) if binary.is_relative_to(ROOT) else binary.name,
                   "size": len(data), "sha256": digest},
        "analysis": {"decoder": "Capstone", "version": CAPSTONE_VERSION,
                     "coordinates": "ELF virtual address and file offset",
                     "execution": "static decode only; captured executable was not run"},
        "outer_helper": {"slot": hex(OUTER_SLOT), "relocation_type": 8,
                         "symbol_index": 0, "target": hex(OUTER_HELPER)},
        "tag4_preparer": {"slot": hex(0x64E8CB8), "relocation_type": 8,
                           "symbol_index": 0, "target": hex(0x364CC80),
                           "call_site": hex(0x44D6ADE)},
        "tag4_followup_helper": {"target": hex(0x46E1CB0),
                                 "call_site": hex(0x44D6D2E),
                                 "arguments": ["rsp+0x10", "rsp+0x170"]},
        "tagged_constructor": {"slot": hex(CONSTRUCTOR_SLOT), "relocation_type": 8,
                               "symbol_index": 0, "target": hex(CONSTRUCTOR)},
        "functions": functions,
        "instructions": instructions,
        "source_spans": span_facts,
    }


def write_packet(result: dict, out: Path) -> None:
    _result_snapshot(result)
    _exact_path(out, "output")
    out.mkdir(parents=True, exist_ok=True)
    (out / "tag5-spans.tsv").unlink(missing_ok=True)
    evidence = {key: value for key, value in result.items() if key != "instructions"}
    (out / "evidence.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    with (out / "functions.tsv").open("w", encoding="utf-8", newline="") as f:
        f.write("start_va\tend_va\tbytes\tinstructions\tfile_offset\tsha256\n")
        for start, end, size, count, offset, digest in result["functions"]:
            f.write(f"{start:#x}\t{end:#x}\t{size}\t{count}\t{offset:#x}\t{digest}\n")
    with (out / "instructions.tsv").open("w", encoding="utf-8", newline="") as f:
        f.write("va\tfunction_start\tsize\tbytes\tmnemonic\toperands\n")
        for va, owner, size, raw, mnemonic, op_str in result["instructions"]:
            f.write(f"{va:#x}\t{owner:#x}\t{size}\t{raw}\t{mnemonic}\t{op_str or '-'}\n")
    with (out / "source-spans.tsv").open("w", encoding="utf-8", newline="") as f:
        f.write("variant\tsource\tdestination\tbytes\tload_va\tload_bytes\tstore_va\tstore_bytes\n")
        for variant, src, dst, size, load_va, load_bytes, store_va, store_bytes in result["source_spans"]:
            f.write(f"{variant}\t{src}\t{dst}\t{size}\t{load_va:#x}\t{load_bytes}\t{store_va:#x}\t{store_bytes}\n")
    files = ["evidence.json", "functions.tsv", "instructions.tsv", "source-spans.tsv"]
    lines = [f"{hashlib.sha256((out / name).read_bytes()).hexdigest()}  {name}" for name in files]
    (out / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "artifacts/node/115/hl-node")
    parser.add_argument("--out", type=Path, default=ROOT / "research/work-items/RE-005-node115-bridge-caller-source-fields")
    args = parser.parse_args()
    result = collect(args.binary)
    write_packet(result, args.out)
    print(json.dumps({"functions": len(result["functions"]),
                      "instructions": len(result["instructions"]),
                      "source_spans": len(result["source_spans"]),
                      "out": str(args.out)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
