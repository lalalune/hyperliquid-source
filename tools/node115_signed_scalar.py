"""Bind one Node115 signed-scalar family to native bytes; never execute the capture."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess

from elf_index import sections
from fde_extents import eh_frame_records

ROOT = Path(__file__).resolve().parents[1]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET = ROOT / "research/work-items/RE-005-node115-signed-scalar"
FUNCTIONS = (
    (0x2935ae0, 357, "a0df652992ddf903932f898c228eb1bd57544e15e8d1a12af1d009f1c0f3a0bf"),
    (0x5659e00, 357, "3aaddb4b9d8b89247ea59d361217a9694f9690919d3274dc3e435a38b11c8bca"),
    (0x58225c0, 316, "f539a558803ddc4d700e9ca5a560a716d2906d2e530bcdf536c1fe6619e45721"),
    (0x5822700, 14, "e9c285d5d073c7afed38f1407c356d1bbd68f7d91948f2527ca58b5c55e64841"),
)
SLOTS = {0x64e6c38: 0x58225c0, 0x64e6c40: 0x5822700, 0x64e7f78: 0x5822700}
TABLES = {
    0x5fdc8c: "a07e3302d57e3302be7e3302247f3302",
    0x928918: "3415d3046915d3045215d304b815d304",
    0x935c24: "03caee041dcaee0410caee04a8caee04",
}


def _exact_int(value, label, maximum=(1 << 64) - 1, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("%s must be an exact integer in range" % label)
    return value


def _exact_data(data):
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    return data


def _exact_str(value, label):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % label)
    return value


def _exact_bytes(value, label):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % label)
    return value


def _exact_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % label)
    return value


def _exact_float(value, label):
    if type(value) is not float:
        raise ValueError("%s must be an exact float" % label)
    return value


def _exact_list(value, label):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % label)
    return value


def _exact_tuple(value, label, length=None):
    if type(value) is not tuple or (length is not None and len(value) != length):
        raise ValueError("%s must be an exact tuple" % label)
    return value


def _exact_dict(value, label):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % label)
    return value


def _exact_set(value, label):
    if type(value) is not set:
        raise ValueError("%s must be an exact set" % label)
    return value


def _exact_hex_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, expect in table.items():
        _exact_int(va, label + " address")
        if type(expect) is not str or not expect or len(expect) % 2:
            raise ValueError("%s values must be exact hex text" % label)
        bytes.fromhex(expect)
    return table


def _exact_int_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, target in table.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target")
    return table


def _exact_calls(calls, label="calls"):
    _exact_tuple(calls, label)
    if not calls:
        raise ValueError("%s must be nonempty" % label)
    for call in calls:
        _exact_tuple(call, label + " entry", 2)
        _exact_int(call[0], label + " address")
        _exact_int(call[1], label + " target")
    return calls


def _exact_references(references):
    _exact_tuple(references, "references")
    if not references:
        raise ValueError("references must be nonempty")
    for reference in references:
        _exact_tuple(reference, "reference", 4)
        va, prefix, length, target = reference
        _exact_int(va, "reference address")
        if type(prefix) is not bytes or not prefix:
            raise ValueError("reference prefix must be exact nonempty bytes")
        _exact_int(length, "reference length", 64)
        if length <= len(prefix):
            raise ValueError("reference length must exceed its prefix")
        _exact_int(target, "reference target")
    return references


def _exact_spans(spans, label="spans"):
    _exact_tuple(spans, label)
    if not spans:
        raise ValueError("%s must be nonempty" % label)
    for span in spans:
        _exact_tuple(span, label + " entry", 2)
        _exact_int(span[0], label + " start")
        _exact_int(span[1], label + " end")
        if span[1] <= span[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return spans


def _exact_fdes(fdes):
    _exact_list(fdes, "fdes")
    if not fdes:
        raise ValueError("fdes must be nonempty")
    starts = set()
    for fde in fdes:
        _exact_dict(fde, "fde")
        start = _exact_int(fde.get("start"), "fde start")
        end = _exact_int(fde.get("end"), "fde end")
        if end <= start or start in starts:
            raise ValueError("fde extents must be nonempty and unique")
        starts.add(start)
    return fdes


def _exact_result(value, label="result"):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact text" % label)
            _exact_result(item, label)
    elif type(value) is list:
        for item in value:
            _exact_result(item, label)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise ValueError("%s values must be exact JSON values" % label)
    return value


def _exact_path(value, label):
    from pathlib import Path as _Path
    if type(value) not in (_Path, type(_Path())):
        raise ValueError("%s must be an exact Path" % label)
    return value


def _exact_path_or_text(value, label):
    if type(value) is str:
        return value
    return _exact_path(value, label)


def _exact_argv(argv):
    if argv is not None and (type(argv) is not list or any(
            type(arg) is not str for arg in argv)):
        raise ValueError("argv must be an exact list of exact text")
    return argv


def _exact_rel(rel, label="relocations"):
    _exact_dict(rel, label)
    for va, target in rel.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target", (1 << 64) - 1, -(1 << 63))
    return rel



def _exact_value(value, label):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_value(key, label)
            _exact_value(item, label)
    elif type(value) in (list, tuple, set, frozenset):
        for item in value:
            _exact_value(item, label)
    elif type(value) not in (str, bytes, int, float, bool, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_data_mutable(data):
    if type(data) not in (bytes, bytearray):
        raise ValueError("data must be exact bytes or bytearray")
    return data


def _exact_sections(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_rows(rows, label="rows"):
    _exact_dict(rows, label)
    for va, row in rows.items():
        _exact_int(va, label + " address")
        _exact_tuple(row, label + " entry", 2)
        if type(row[0]) is not str or not row[0] or len(row[0]) % 2:
            raise ValueError("%s bytes must be exact hex text" % label)
        bytes.fromhex(row[0])
        _exact_str(row[1], label + " text")
    return rows


def _exact_range(entry, label):
    _exact_tuple(entry, label, 2)
    _exact_int(entry[0], label + " start")
    _exact_int(entry[1], label + " end")
    if entry[1] <= entry[0]:
        raise ValueError("%s end must exceed start" % label)
    return entry

def _exact_pinned(value, label, allow_bool=False, allow_float=False):
    if type(value) is dict:
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple, float, bool):
                raise ValueError("%s keys must be exact" % label)
            _exact_pinned(key, label, allow_bool, allow_float)
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) in (list, tuple, set, frozenset):
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for item in value:
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) is bool:
        if not allow_bool:
            raise ValueError("%s values must not be bool" % label)
    elif type(value) is float:
        if not allow_float:
            raise ValueError("%s values must not be float" % label)
    elif type(value) is int:
        if not -(1 << 63) <= value <= (1 << 64):
            raise ValueError("%s values must be in range" % label)
    elif type(value) not in (str, bytes, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_hex_text(value, label):
    _exact_str(value, label)
    if not value or len(value) % 2:
        raise ValueError("%s must be exact hex text" % label)
    bytes.fromhex(value)
    return value




def _exact_callable(value, label):
    if not callable(value):
        raise ValueError("%s must be callable" % label)
    return value


def _exact_out_int(value, label):
    _exact_list(value, label)
    if len(value) != 1:
        raise ValueError("%s must hold one value" % label)
    _exact_int(value[0], label + " value")
    return value


def _exact_out_result(value):
    _exact_list(value, "result")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not bytes):
        raise ValueError("result must hold exact bytes or None")
    return value


def _exact_out_fragment(value):
    if value is None:
        return value
    _exact_list(value, "fragment checksum")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not int):
        raise ValueError("fragment checksum must hold an exact integer or None")
    return value


def _exact_param(param):
    _exact_dict(param, "param")
    _exact_value(param, "param")
    return param


def _exact_case(case):
    _exact_dict(case, "case")
    for field in ("group", "scenario", "param", "expected"):
        _exact_str(case.get(field), "case " + field)
    if "id" in case:
        _exact_str(case["id"], "case id")
    return case


def _exact_script(script, label="script"):
    _exact_list(script, label)
    for entry in script:
        _exact_dict(entry, label + " entry")
        _exact_value(entry, label + " entry")
    return script


def _exact_secs(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        for field in ("type", "address", "offset", "size"):
            _exact_int(sec.get(field), "section " + field)
        if "name" in sec:
            _exact_str(sec["name"], "section name")
        if "flags" in sec:
            _exact_int(sec["flags"], "section flags")
    return secs


def _exact_extents(extents, label="extents"):
    if type(extents) not in (list, set, tuple) or not extents:
        raise ValueError("%s must be an exact nonempty container" % label)
    for extent in extents:
        _exact_tuple(extent, label + " entry", 2)
        _exact_int(extent[0], label + " start")
        _exact_int(extent[1], label + " end")
        if extent[1] <= extent[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return extents


def _exact_roles(roles):
    _exact_list(roles, "roles")
    if not roles or any(type(role) is not str for role in roles):
        raise ValueError("roles must be exact text")
    return roles



def _exact_by_offset(by_offset):
    _exact_dict(by_offset, "relocations")
    for va, entry in by_offset.items():
        _exact_int(va, "relocation address")
        _exact_tuple(entry, "relocation entry", 2)
        _exact_str(entry[0], "relocation kind")
        if type(entry[1]) is int:
            _exact_int(entry[1], "relocation target", 1 << 64, -(1 << 63))
        else:
            _exact_str(entry[1], "relocation target")
    return by_offset


def _exact_targets(targets):
    if type(targets) not in (list, tuple, set) or not targets:
        raise ValueError("targets must be an exact nonempty container")
    for target in targets:
        _exact_int(target, "target")
    return targets


def _exact_handle(handle):
    _exact_dict(handle, "handle")
    if set(handle) != {"root", "height", "size"}:
        raise ValueError("handle keys must be exact")
    for field in ("root", "height", "size"):
        _exact_int(handle[field], "handle " + field)
    return handle


def _exact_pin_table(table, hex_text=False):
    _exact_dict(table, "pin table")
    for label, entry in table.items():
        _exact_str(label, "pin label")
        _exact_tuple(entry, "pin entry", 2)
        _exact_int(entry[0], "pin site")
        if hex_text:
            _exact_hex_text(entry[1], "pin bytes")
        elif type(entry[1]) is not bytes or not entry[1]:
            raise ValueError("pin bytes must be exact nonempty bytes")
    return table


def _exact_secs_map(secs):
    _exact_dict(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for name, sec in secs.items():
        _exact_str(name, "section name")
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_starts(starts, by_start):
    _exact_list(starts, "starts")
    if not starts:
        raise ValueError("starts must be nonempty")
    for start in starts:
        _exact_int(start, "start")
    _exact_dict(by_start, "bodies")
    for start, body in by_start.items():
        _exact_int(start, "body start")
        _exact_dict(body, "body")
        _exact_int(body.get("start"), "body start")
        _exact_int(body.get("end"), "body end")
        if body["end"] <= body["start"]:
            raise ValueError("body extents must be nonempty")
    return starts



def _exact_image_data(value, label="data"):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)


def _exact_spec(spec):
    _exact_dict(spec, "spec")
    for key in spec:
        _exact_str(key, "spec key")
    _exact_value(spec, "spec")
    return spec


def _exact_image(image):
    if type(image) in (str, bytes, bytearray, int, float, bool, list, tuple,
                       dict, set, frozenset, type(None)):
        raise ValueError("image must be an exact image object")
    if not (callable(getattr(image, "read", None)) or
            callable(getattr(image, "offset", None))):
        raise ValueError("image must be an exact image object")
    return image


def _exact_secs(secs):
    _exact_list(secs, "sections")
    for sec in secs:
        _exact_dict(sec, "section")
        for key, value in sec.items():
            _exact_str(key, "section key")
            if key == "name":
                _exact_str(value, "section name")
            else:
                _exact_int(value, "section " + key, 1 << 64, -(1 << 63))
    return secs


def _exact_fde(fde):
    _exact_dict(fde, "fde")
    for key, value in fde.items():
        _exact_str(key, "fde key")
        if value is not None:
            _exact_int(value, "fde " + key)
    return fde


def _exact_condition(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    return condition



def _exact_tables():
    _exact_tuple(FUNCTIONS, "functions")
    _exact_pinned(FUNCTIONS, "functions")
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_dict(SLOTS, "slots")
    _exact_pinned(SLOTS, "slots")
    _exact_dict(TABLES, "tables")
    _exact_pinned(TABLES, "tables")

def need(condition, message):
    if type(condition) not in (bool, int):
        raise ValueError("condition must be an exact bool or int")
    _exact_str(message, "message")
    if not condition:
        raise ValueError(message)


def image(blob):
    _exact_image_data(blob, "blob")
    _exact_tables()
    need(hashlib.sha256(blob).hexdigest() == SHA, "Node115 identity mismatch")
    secs = sections(blob)
    need(len({s["name"] for s in secs}) == len(secs), "duplicate section")
    def read(va, size):
        matches = [s for s in secs if s["type"] != 8 and s["flags"] & 2
                   and s["address"] <= va and va + size <= s["address"] + s["size"]]
        need(len(matches) == 1, "ambiguous/outside VA range")
        off = matches[0]["offset"] + va - matches[0]["address"]
        return blob[off:off + size]
    return secs, read


def analyze(blob):
    _exact_image_data(blob, "blob")
    _exact_tables()
    secs, read = image(blob)
    _, fdes = eh_frame_records(blob, secs)
    records = []
    for start, size, digest in FUNCTIONS:
        need(sum(f["start"] == start and f["end"] == start + size for f in fdes) == 1,
             "FDE extent mismatch")
        need(hashlib.sha256(read(start, size)).hexdigest() == digest, "body mismatch")
        records.append({"start": hex(start), "end": hex(start + size),
                        "size": size, "sha256": digest})
    rel = next(s for s in secs if s["name"] == ".rela.dyn")
    found = {}
    for off in range(rel["offset"], rel["offset"] + rel["size"], 24):
        slot, info, addend = struct.unpack_from("<QQq", blob, off)
        if slot in SLOTS:
            need(info & 0xffffffff == 8 and slot not in found, "relative slot ambiguity")
            found[slot] = addend
    need(found == SLOTS, "helper relocation mismatch")
    tables = []
    for base, expected in TABLES.items():
        raw = read(base, 16)
        need(raw.hex() == expected, "jump table mismatch")
        tables.append({"base": hex(base), "raw": raw.hex(),
                       "destinations": [hex(base + x) for x in struct.unpack("<iiii", raw)]})
    return {"targetSha256": SHA, "coordinate": "linked ELF VA before load bias",
            "functions": records, "relativeSlots": {hex(k): hex(v) for k, v in SLOTS.items()},
            "jumpTables": tables, "targetExecuted": False}


def verify_rows(raw, start, rows):
    _exact_bytes(raw, "raw")
    _exact_int(start, "start", 1 << 128, -(1 << 128))
    _exact_list(rows, "rows")
    for _row in rows:
        _exact_tuple(_row, "row", 2)
        _exact_int(_row[0], "row address")
        _exact_bytes(_row[1], "row bytes")
    _exact_tables()
    cursor = 0
    for address, code in rows:
        need(code and len(code) <= 15 and address == start + cursor, "row gap/overlap")
        need(raw[cursor:cursor + len(code)] == code, "row bytes differ from target")
        cursor += len(code)
    need(cursor == len(raw), "incomplete rows")


def capstone_rows(text):
    _exact_str(text, "text")
    _exact_tables()
    rows = []
    for line in text.splitlines():
        fields = line.split("\t")
        need(len(fields) == 4, "Capstone row fields")
        rows.append((int(fields[0], 16), bytes.fromhex(fields[1])))
    return rows


def gnu_rows(text):
    _exact_str(text, "text")
    _exact_tables()
    rows = []
    for line in text.splitlines():
        match = re.match(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)\s*(\S.*)?$", line)
        if match:
            rows.append((int(match[1], 16), bytes.fromhex(match[2])))
    return rows


def verify(binary, packet=PACKET):
    blob = Path(binary).read_bytes()
    records = analyze(blob)
    need(json.loads((packet / "records.json").read_text()) == records, "records differ")
    _, read = image(blob)
    counts = []
    for start, size, _ in FUNCTIONS:
        cap = capstone_rows((packet / f"{start:x}.capstone.tsv").read_text())
        gnu = gnu_rows((packet / f"{start:x}.objdump").read_text())
        verify_rows(read(start, size), start, cap)
        verify_rows(read(start, size), start, gnu)
        need(cap == gnu, "independent decoder rows differ")
        counts.append(len(cap))
    need(counts == [99, 99, 95, 5], "instruction denominator differs")
    return {"functions": 4, "bytes": 1044, "rows": sum(counts), "rawEqualRows": True,
            "targetExecuted": False}


def collect(binary, packet, objdump):
    import capstone
    blob = Path(binary).read_bytes()
    records = analyze(blob)
    _, read = image(blob)
    packet.mkdir(parents=True, exist_ok=False)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for start, size, _ in FUNCTIONS:
        instructions = list(cs.disasm(read(start, size), start))
        text = "\n".join(f"{x.address:x}\t{x.bytes.hex()}\t{x.mnemonic}\t{x.op_str}"
                         for x in instructions) + "\n"
        result = subprocess.run([str(objdump), "-d", "-w", "--insn-width=16",
                                 f"--start-address={start}", f"--stop-address={start+size}",
                                 str(binary)], capture_output=True, timeout=40)
        need(result.returncode == 0, "GNU disassembler failed")
        (packet / f"{start:x}.objdump").write_bytes(result.stdout)
        (packet / f"{start:x}.capstone.tsv").write_text(text, encoding="utf-8")
    (packet / "records.json").write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    return verify(binary, packet)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "artifacts/node/115/hl-node")
    parser.add_argument("--packet", type=Path, default=PACKET)
    parser.add_argument("--collect", action="store_true")
    parser.add_argument("--objdump", type=Path)
    args = parser.parse_args()
    if args.collect:
        need(args.objdump is not None, "--collect requires explicit --objdump")
        result = collect(args.binary, args.packet, args.objdump)
    else:
        result = verify(args.binary, args.packet)
    print(json.dumps(result, sort_keys=True))
