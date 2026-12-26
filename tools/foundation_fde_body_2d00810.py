#!/usr/bin/env python3
"""RE-001 node #115: FDE body extent and direct-call edge for 0x2d00810..0x2d009ef.

Reads the pinned target in place. Never executes or copies it.
Re-derives the target digest, .text section, window bounds, file offset, body
digest and FDE presence from the target bytes, then compares the recorded
window fields in the saved packet with those derived values. Also re-derives
the direct call edge at 0x2d00849 from its five pinned instruction bytes and
compares each recorded numeric and byte field of that edge.

Every identity fact is read through one validated reader: the readelf
section table and FDE stream are parsed with exact canonical grammars (one
.text, exact type/flags, one FDE record whose offset/length/CIE fields agree),
and evidence.json is read as one exact packet (no duplicate keys, no
NaN/Infinity, exact field sets and exact types, target size and text_section
cross-checked, the recorded fde_record compared with the derived record).
Limits: this checker does not recount objdump lines; that count is a recorded
observation, held to its exact recorded type and value. Explanatory strings
are held to their recorded identity, not re-derived. The callee identity is
prior RE-011 interpretation only, not a recovered symbol.
"""
import hashlib
import json


def _exact_json_read_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError('json read requires unique object keys')
        obj[key] = value
    return obj


def _exact_json_read_constant(name):
    raise ValueError('json read refuses non-finite constant %s' % name)


def _exact_json_read_float(text):
    value = float(text)
    if value != value or value in (float('inf'), float('-inf')):
        raise ValueError('json read refuses non-finite numbers')
    return value


def _exact_json_read_check(value):
    if type(value) is str:
        try:
            value.encode('utf-8')
        except UnicodeEncodeError:
            raise ValueError('json read requires UTF-8 text') from None
    elif type(value) is dict:
        for key, item in value.items():
            _exact_json_read_check(key)
            _exact_json_read_check(item)
    elif type(value) is list:
        for item in value:
            _exact_json_read_check(item)
    return value


def _exact_json_read_text(text):
    if type(text) is bytes:
        text = text.decode('utf-8')
    if type(text) is not str:
        raise ValueError('json read requires exact str/bytes text')
    return text


def _exact_json_loads(text):
    return _exact_json_read_check(json.loads(
        _exact_json_read_text(text),
        object_pairs_hook=_exact_json_read_object,
        parse_constant=_exact_json_read_constant,
        parse_float=_exact_json_read_float))


def _exact_json_load(handle):
    return _exact_json_loads(handle.read())

import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
PACKET = os.environ.get(
    "FDE_BODY_PACKET_DIR",
    os.path.join(ROOT, "research", "work-items", "RE-001-node115-fde-body-2d00810"),
)
EVIDENCE = os.path.join(PACKET, "evidence.json")

PINNED_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_START = 0x2d00810
WINDOW_END = 0x2d009ef
WINDOW_SIZE = WINDOW_END - WINDOW_START
FILE_OFFSET = 0x2cff810
BODY_SHA256 = "743cdc0425af36017af36e8e2882b9896eeb29ebe547eb3600368ef4118d99d3"
TEXT_VA = 0x1419300
TEXT_OFF = 0x1418300
TEXT_SIZE = 0x4fd7700
CALL_VA = 0x2d00849
CALL_NEXT_VA = 0x2d0084e
CALL_FILE_OFFSET = 0x2cff849
CALL_BYTES = bytes.fromhex("e82214d2ff")
CALL_INSTRUCTION_BYTES_STR = "e8 22 14 d2 ff"
CALL_OPCODE_STR = "e8 (call rel32)"
CALL_DISP_BYTES_STR = "22 14 d2 ff"
CALL_DISP_SIGNED_STR = "-0x2debde"
CALL_DISP_DECIMAL = -3009502
CALL_TARGET_VA = 0x2a21c70
CALL_CALLEE_LABEL = (
    "prior RE-011 interpretation only: role=block_number_resolver in "
    "research/work-items/RE-011-evm-fee-history-115/functions.json "
    "(start_va 0x2a21c70, end_va_exclusive 0x2a225bd); not a recovered symbol"
)
TARGET_SIZE = 105896032
FDE_RECORD = (
    "004f30bc 0000000000000050 0015c994 FDE cie=0039672c "
    "pc=0000000002d00810..0000000002d009ef"
)
OBJDUMP_LINE_COUNT = 132


def fail(message):
    # A non-str message (123, None) rode into the failure record
    # unchecked, so the record itself was malformed.
    if type(message) is not str:
        raise ValueError('fail requires exact str message')
    sys.stderr.write("FAIL: " + message + "\n")
    return 1


def signed_hex(value):
    if value < 0:
        return "-0x%x" % (-value)
    return "0x%x" % value


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_body(path, offset, size):
    with open(path, "rb") as handle:
        handle.seek(offset)
        return handle.read(size)


SECTION_TYPES = frozenset({
    "NULL", "PROGBITS", "SYMTAB", "STRTAB", "RELA", "HASH", "DYNAMIC",
    "NOTE", "NOBITS", "REL", "SHLIB", "DYNSYM", "INIT_ARRAY", "FINI_ARRAY",
    "PREINIT_ARRAY", "GROUP", "SYMTAB_SHNDX", "GNU_ATTRIBUTES", "GNU_HASH",
    "GNU_LIBLIST", "CHECKSUM", "LOSUNW", "SUNW_move", "SUNW_COMDAT",
    "SUNW_syminfo", "VERDEF", "VERNEED", "VERSYM", "SPARC_GOTDATA",
    "AMD64_UNWIND", "ARM_EXIDX", "ARM_PREEMPTMAP", "ARM_ATTRIBUTES",
    "ARM_DEBUGOVERLAY", "ARM_OVERLAYSECTION", "X86_64_UNWIND",
    "RISCV_ATTRIBUTES", "MIPS_REGINFO", "MIPS_OPTIONS", "MIPS_DWARF",
})
SECTION_FLAGS = "WAXMSILOGTCxoEp"
_SECTION_ROW = re.compile(
    r"^  \[ *(\d+)\] (\S*) +(\S+) +([0-9a-f]+) ([0-9a-f]+) ([0-9a-f]+) "
    r"([0-9a-f]{2})(?: +([A-Za-z]+))? +(\d+) +(\d+) +(\d+)$"
)
_SECTION_COUNT = re.compile(
    r"^There are (\d+) section headers, starting at offset 0x([0-9a-f]+):$"
)
_FDE_ROW = re.compile(
    r"^([0-9a-f]{8}) ([0-9a-f]{16}) ([0-9a-f]{8}) FDE cie=([0-9a-f]{8}) "
    r"pc=([0-9a-f]{16})\.\.([0-9a-f]{16})$"
)


def _canonical_hex(text, min_width, exact_width=None):
    if exact_width is not None and len(text) != exact_width:
        return False
    if len(text) < min_width:
        return False
    # readelf zero-pads to the minimum width and never beyond it.
    return len(text) == min_width or not text.startswith("0")


def parse_section_headers(stdout):
    """One validated reader for `readelf -S --wide` output.

    Returns {name: (type, addr, off, size, entsize, flags, link, info,
    align)} or None for any malformed, duplicate or non-canonical spelling.
    """
    if not isinstance(stdout, str) or "\r" in stdout or "\x00" in stdout:
        return None
    lines = stdout.split("\n")
    count = None
    rows = {}
    names = set()
    expected_index = 0
    in_table = False
    for line in lines:
        match = _SECTION_COUNT.match(line)
        if match is not None:
            if count is not None:
                return None
            count = int(match.group(1))
            if str(count) != match.group(1) or count == 0:
                return None
            continue
        if line == "Section Headers:":
            if in_table or rows:
                return None
            in_table = True
            continue
        if not in_table:
            continue
        if line.startswith("  [Nr] Name"):
            continue
        match = _SECTION_ROW.match(line)
        if match is None:
            if rows:
                break
            if line == "":
                continue
            return None
        (index, name, stype, addr, off, size, entsize, flags,
         link, info, align) = match.groups()
        if index != str(expected_index):
            return None
        expected_index += 1
        if stype not in SECTION_TYPES:
            return None
        if not _canonical_hex(addr, 16, 16):
            return None
        if not _canonical_hex(off, 6) or not _canonical_hex(size, 6):
            return None
        flags = flags or ""
        if len(set(flags)) != len(flags):
            return None
        positions = [SECTION_FLAGS.find(flag) for flag in flags]
        if -1 in positions or positions != sorted(positions):
            return None
        for number in (link, info, align):
            if str(int(number)) != number:
                return None
        align_value = int(align)
        if align_value & (align_value - 1):
            return None
        if align_value == 0 and expected_index != 1:
            return None
        if expected_index == 1:
            if name != "" or stype != "NULL" or flags:
                return None
        else:
            if not name or name in names:
                return None
            if any(ord(char) < 0x21 or ord(char) > 0x7e for char in name):
                return None
            names.add(name)
        rows[name] = (
            stype, int(addr, 16), int(off, 16), int(size, 16),
            int(entsize, 16), flags, int(link), int(info), align_value,
        )
    if count is None or expected_index != count or not rows:
        return None
    return rows


def text_section_from(stdout):
    rows = parse_section_headers(stdout)
    if rows is None or ".text" not in rows:
        return None
    stype, va, off, size, entsize, flags, link, info, _align = rows[".text"]
    if stype != "PROGBITS" or flags != "AX" or entsize != 0:
        return None
    if link != 0 or info != 0:
        return None
    return va, off, size


def _readelf(args):
    proc = subprocess.run(
        ["readelf"] + args + [TARGET], capture_output=True
    )
    if proc.returncode != 0:
        return None
    try:
        return proc.stdout.decode("ascii")
    except UnicodeDecodeError:
        return None


def text_section():
    stdout = _readelf(["-S", "--wide"])
    if stdout is None:
        return None
    return text_section_from(stdout)


def fde_record_from(stdout):
    """One validated reader for `readelf --debug-dump=frames-interp`.

    Returns the single FDE record line for the recorded pc range, with its
    offset/length/CIE-pointer fields in agreement, or None. Any other line
    claiming to be an FDE for this range, a duplicate, or a malformed
    spelling refuses the whole stream.
    """
    if not isinstance(stdout, str) or "\r" in stdout or "\x00" in stdout:
        return None
    needle = "pc=%016x..%016x" % (WINDOW_START, WINDOW_END)
    found = None
    for line in stdout.split("\n"):
        if needle not in line:
            continue
        match = _FDE_ROW.match(line)
        if match is None or found is not None:
            return None
        offset, length, cie_pointer, cie, pc_start, pc_end = match.groups()
        offset = int(offset, 16)
        length = int(length, 16)
        cie_pointer = int(cie_pointer, 16)
        cie = int(cie, 16)
        if int(pc_start, 16) != WINDOW_START or int(pc_end, 16) != WINDOW_END:
            return None
        # The stored CIE pointer is relative to its own field at offset+4.
        if cie >= offset or cie_pointer != offset + 4 - cie:
            return None
        if length < 0x10 or length % 4 or offset % 4:
            return None
        found = line
    return found


def fde_line():
    stdout = _readelf(["--debug-dump=frames-interp"])
    if stdout is None:
        return None
    return fde_record_from(stdout)


def _strict_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate key %r" % key)
        obj[key] = value
    return obj


def _reject_constant(name):
    raise ValueError("non-JSON constant %s" % name)


def load_evidence_text(text):
    if not isinstance(text, str):
        return None
    try:
        return _exact_json_read_check(json.loads(_exact_json_read_text(text), object_pairs_hook=_strict_object, parse_constant=_reject_constant, parse_float=_exact_json_read_float))
    except ValueError:
        return None


def load_evidence():
    if not os.path.isfile(EVIDENCE):
        return None, "missing packet evidence %s" % EVIDENCE
    try:
        with open(EVIDENCE, "rb") as handle:
            raw = handle.read()
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return None, "cannot read packet evidence: %s" % exc
    data = load_evidence_text(text)
    if data is None:
        return None, "cannot read packet evidence: malformed JSON identity"
    return data, None


def check_target():
    if not os.path.isfile(TARGET):
        return fail("missing target " + TARGET)
    if os.path.getsize(TARGET) != TARGET_SIZE:
        return fail(
            "target size %d does not match pinned %d"
            % (os.path.getsize(TARGET), TARGET_SIZE)
        )
    digest = sha256_file(TARGET)
    if digest != PINNED_SHA256:
        return fail("target digest %s does not match pinned %s" % (digest, PINNED_SHA256))
    return 0


def check_window():
    section = text_section()
    if section is None:
        return fail("cannot resolve .text from readelf -S"), None
    va, off, size = section
    if (va, off, size) != (TEXT_VA, TEXT_OFF, TEXT_SIZE):
        return fail(
            ".text section mismatch: got va=0x%x off=0x%x size=0x%x" % (va, off, size)
        ), None
    if WINDOW_START < va or WINDOW_END > va + size:
        return fail("window 0x%x..0x%x is outside .text" % (WINDOW_START, WINDOW_END)), None
    if WINDOW_SIZE != 479:
        return fail("window size %d != 479" % WINDOW_SIZE), None
    expected_offset = off + (WINDOW_START - va)
    if expected_offset != FILE_OFFSET:
        return fail("file offset 0x%x != recorded 0x%x" % (expected_offset, FILE_OFFSET)), None
    body = read_body(TARGET, FILE_OFFSET, WINDOW_SIZE)
    if len(body) != WINDOW_SIZE:
        return fail("short read: %d bytes, expected %d" % (len(body), WINDOW_SIZE)), None
    digest = hashlib.sha256(body).hexdigest()
    if digest != BODY_SHA256:
        return fail("body digest %s != recorded %s" % (digest, BODY_SHA256)), None
    line = fde_line()
    if line is None:
        return fail("no FDE record for the recorded window"), None
    if line != FDE_RECORD:
        return fail("FDE record %r != recorded %r" % (line, FDE_RECORD)), None
    return 0, line


def check_call_edge():
    if CALL_VA < WINDOW_START or CALL_VA + 5 > WINDOW_END:
        return fail("call site 0x%x is outside the recorded window" % CALL_VA)
    offset = FILE_OFFSET + (CALL_VA - WINDOW_START)
    if offset != CALL_FILE_OFFSET:
        return fail(
            "call site file offset 0x%x != recorded 0x%x" % (offset, CALL_FILE_OFFSET)
        )
    raw = read_body(TARGET, offset, 5)
    if len(raw) != 5:
        return fail("short read at call site: %d bytes, expected 5" % len(raw))
    print("call_site: va=0x%x file_offset=0x%x bytes=%s" % (CALL_VA, offset, raw.hex(" ")))
    if raw != CALL_BYTES:
        return fail("call bytes %s != recorded %s" % (raw.hex(), CALL_BYTES.hex()))
    if raw[0] != 0xE8:
        return fail("call opcode 0x%02x is not e8 (call rel32)" % raw[0])
    disp_bytes = raw[1:5]
    displacement = int.from_bytes(disp_bytes, "little", signed=True)
    next_va = CALL_VA + 5
    print(
        "call_displacement: bytes=%s signed=%s decimal=%d"
        % (disp_bytes.hex(" "), signed_hex(displacement), displacement)
    )
    if displacement != CALL_DISP_DECIMAL:
        return fail(
            "derived displacement %d (%s) != recorded %d (%s)"
            % (
                displacement,
                signed_hex(displacement),
                CALL_DISP_DECIMAL,
                CALL_DISP_SIGNED_STR,
            )
        )
    if next_va != CALL_NEXT_VA:
        return fail(
            "derived next-instruction va 0x%x != recorded 0x%x" % (next_va, CALL_NEXT_VA)
        )
    target = next_va + displacement
    print(
        "call_target: next_va=0x%x + %s = 0x%x"
        % (next_va, signed_hex(displacement), target)
    )
    if target != CALL_TARGET_VA:
        return fail(
            "derived call target 0x%x != recorded 0x%x (displacement %d)"
            % (target, CALL_TARGET_VA, displacement)
        )
    return 0


EDGE_FIELDS = (
    ("instruction_va", "0x%x" % CALL_VA),
    ("instruction_bytes", CALL_INSTRUCTION_BYTES_STR),
    ("opcode", CALL_OPCODE_STR),
    ("displacement_bytes_le", CALL_DISP_BYTES_STR),
    ("displacement_signed_le", CALL_DISP_SIGNED_STR),
    ("displacement_decimal", CALL_DISP_DECIMAL),
    ("next_instruction_va", "0x%x" % CALL_NEXT_VA),
    ("target_va", "0x%x" % CALL_TARGET_VA),
)


_TOP_KEYS = frozenset({
    "task", "question", "target", "target_sha256", "target_size_bytes",
    "window", "fde_record", "text_section", "objdump_line_count",
    "call_edge", "selection_rule", "ownership", "re_derived_by_checker",
    "recorded_not_re_derived", "limits",
})
_WINDOW_KEYS = frozenset({
    "start", "end", "size_bytes", "file_offset", "body_sha256", "covered",
})
_TEXT_KEYS = frozenset({"va", "file_offset", "size"})
_EDGE_KEYS = frozenset(
    [field for field, _expected in EDGE_FIELDS]
    + ["derivation", "callee_label", "caller_ownership"]
)
_RE_DERIVED = ['target_sha256', 'text_section.va', 'text_section.file_offset', 'text_section.size', 'window.start', 'window.end', 'window.size_bytes', 'window.file_offset', 'window.body_sha256', 'presence of an FDE record for the exact pc range', 'call_edge.instruction_va', 'call_edge.instruction_bytes', 'call_edge.opcode', 'call_edge.displacement_bytes_le', 'call_edge.displacement_signed_le', 'call_edge.displacement_decimal', 'call_edge.next_instruction_va', 'call_edge.target_va']
_RECORDED_NOT_RE_DERIVED = ['fde_record (full text; the checker only confirms an FDE exists for the pc range)', 'objdump_line_count (recorded observation; the checker does not recount objdump lines)', 'call_edge.derivation (explanatory string; the checker does not compare it)', 'call_edge.callee_label (explanatory string; the checker does not compare it)', 'call_edge.caller_ownership (explanatory string; the checker does not compare it)']


def _exact(value, expected):
    # Exact identity: 479.0, True and "479" must not alias the integer 479.
    return type(value) is type(expected) and value == expected


def check_evidence(data, derived_fde_record=None):
    if not isinstance(data, dict):
        return fail("evidence.json is not an object")
    if frozenset(data) != _TOP_KEYS:
        return fail("evidence field set mismatch")
    for field in ("question", "selection_rule", "ownership", "limits"):
        if not isinstance(data[field], str) or not data[field]:
            return fail("evidence %s mismatch" % field)
    if data["task"] != "RE-001":
        return fail("evidence task mismatch")
    if data["target"] != "artifacts/node/115/hl-node":
        return fail("evidence target mismatch")
    if data["target_sha256"] != PINNED_SHA256:
        return fail("evidence target_sha256 mismatch")
    if not _exact(data["target_size_bytes"], TARGET_SIZE):
        return fail("evidence target_size_bytes mismatch")
    if data["fde_record"] != FDE_RECORD:
        return fail("evidence fde_record mismatch")
    if derived_fde_record is not None and data["fde_record"] != derived_fde_record:
        return fail("evidence fde_record does not match the derived record")
    if not _exact(data["objdump_line_count"], OBJDUMP_LINE_COUNT):
        return fail("evidence objdump_line_count mismatch")
    if data["re_derived_by_checker"] != _RE_DERIVED:
        return fail("evidence re_derived_by_checker mismatch")
    if data["recorded_not_re_derived"] != _RECORDED_NOT_RE_DERIVED:
        return fail("evidence recorded_not_re_derived mismatch")
    window = data["window"]
    if not isinstance(window, dict) or frozenset(window) != _WINDOW_KEYS:
        return fail("evidence window missing")
    if window["start"] != "0x%x" % WINDOW_START:
        return fail("evidence window start mismatch")
    if window["end"] != "0x%x" % WINDOW_END:
        return fail("evidence window end mismatch")
    if not _exact(window["size_bytes"], WINDOW_SIZE):
        return fail("evidence window size mismatch")
    if window["file_offset"] != "0x%x" % FILE_OFFSET:
        return fail("evidence file_offset mismatch")
    if window["body_sha256"] != BODY_SHA256:
        return fail("evidence body_sha256 mismatch")
    if window["covered"] is not False:
        return fail("evidence window covered mismatch")
    text = data["text_section"]
    if not isinstance(text, dict) or frozenset(text) != _TEXT_KEYS:
        return fail("evidence text_section missing")
    if text["va"] != "0x%x" % TEXT_VA:
        return fail("evidence text_section va mismatch")
    if text["file_offset"] != "0x%x" % TEXT_OFF:
        return fail("evidence text_section file_offset mismatch")
    if text["size"] != "0x%x" % TEXT_SIZE:
        return fail("evidence text_section size mismatch")
    edge = data["call_edge"]
    if not isinstance(edge, dict) or frozenset(edge) != _EDGE_KEYS:
        return fail("evidence call_edge missing")
    for field, expected in EDGE_FIELDS:
        if not _exact(edge[field], expected):
            return fail("evidence call_edge %s mismatch" % field)
    if edge["derivation"] != "0x%x + (%s) = 0x%x" % (
        CALL_NEXT_VA, CALL_DISP_SIGNED_STR, CALL_TARGET_VA
    ):
        return fail("evidence call_edge derivation mismatch")
    if edge["callee_label"] != CALL_CALLEE_LABEL:
        return fail("evidence call_edge callee_label mismatch")
    if not isinstance(edge["caller_ownership"], str) or not edge["caller_ownership"]:
        return fail("evidence call_edge caller_ownership mismatch")
    return 0


def main():
    code = check_target()
    if code:
        return code
    code, derived_fde_record = check_window()
    if code:
        return code
    code = check_call_edge()
    if code:
        return code
    data, error = load_evidence()
    if data is None:
        return fail(error)
    code = check_evidence(data, derived_fde_record)
    if code:
        return code
    print(
        "ok: window 0x%x..0x%x size=%d body_sha256=%s"
        % (WINDOW_START, WINDOW_END, WINDOW_SIZE, BODY_SHA256)
    )
    print("ok: call edge 0x%x -> 0x%x (%s)" % (CALL_VA, CALL_TARGET_VA, CALL_CALLEE_LABEL))
    return 0


if __name__ == "__main__":
    sys.exit(main())
