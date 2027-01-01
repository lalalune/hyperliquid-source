#!/usr/bin/env python3
"""Re-derive the node #115 RE-011 small-input ordering evidence from bytes.

The helper window 0x26ce540..0x26ce5ec is read from the pinned target
artifacts/node/115/hl-node in place. This checker never executes or copies the
target and never writes to artifacts/. It re-derives the caller call site, the
window digest, the comparison instruction bytes, the 32-byte record stride and
an independent unsigned 128-bit comparison/sort model. The byte-backed
values derived from the target are compared with the recorded evidence; fixed
values (the FDE pc limits and the 24/32-byte movement widths) are checked
against the recorded constants.

Every identity fact is read through one validated reader: the ELF header and
PT_LOAD table must spell the recorded linux-x86-64 image exactly (no writable
or overlapping loads, no truncated or padded program headers), instruction
sites must be complete prefix-free encodings in window order (CMP/SBB are the
recorded reg,mem forms with a complete ModRM/SIB/displacement, JAE/JB carry
no prefix), recorded integers and hex bytes must use their canonical
spellings (no bool/float aliasing, no respaced or uppercase hex), the model
limbs are exact unsigned 64-bit values, and the packet is strict JSON with
exact key sets whose README/evidence digests match MANIFEST.sha256.

Limit: the recorded FDE pc_start/pc_end are compared with the window constants
and are not re-parsed from .eh_frame here. This packet retains no frames.txt, so
the FDE extent is a recorded readelf value and is not re-derived by this checker.
"""
from __future__ import annotations


def _strict_int_base16(value):
    """Parse a canonical hex integer, refusing silent canonicalisation.

    Plain int(value, 16) silently accepts surrounding whitespace, a
    leading + or - sign, and underscores between digits, so malformed
    hex evidence fields are quietly normalised instead of refused.
    Only bare hex digits with an optional 0x/0X prefix are accepted.
    """
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("ascii")
    if not isinstance(value, str) or not value:
        raise ValueError("non-canonical hex integer: %r" % (value,))
    digits = value[2:] if value[:2] in ("0x", "0X") else value
    if not digits or any(c not in "0123456789abcdefABCDEF" for c in digits):
        raise ValueError("non-canonical hex integer: %r" % (value,))
    return int(digits, 16)


import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032
PACKET_REL = "research/work-items/RE-011-node115-small-input-ordering"
HELPER_ENTRY = 0x26CE540
HELPER_END = 0x26CE5EC
WINDOW_START = HELPER_ENTRY
WINDOW_END = HELPER_END
WINDOW_SHA256 = "a4ac8ddf95b3cbfb5ed4acb30ac773f7bbd95bdc6c050bee03a2ad5e9a96f693"
CALLER_CALL = 0x2A2121D
CALL_TARGET = HELPER_ENTRY
CALL_BYTES = bytes.fromhex("e81ed3caff")
STRIDE_BYTES = 32
HELD_WRITE_BYTES = 24
CMP_FAMILY = (0x38, 0x39, 0x3A, 0x3B)
SBB_FAMILY = (0x18, 0x19, 0x1A, 0x1B)
PREFIXES = (0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3)
SITE_KINDS = ("read", "write", "step")
FDE_LIMIT = (
    "FDE pc limits are compared with the recorded window constants; this checker "
    "does not re-parse .eh_frame. No frames.txt is retained in this packet."
)
CMP_VA = 0x26CE592
SBB_VA = 0x26CE599
JAE_VA = 0x26CE59D
JAE_TARGET = 0x26CE57E
BACK_VA = 0x26CE5E1
BACK_TARGET = 0x26CE5B0
INNER_CMP_VA = 0x26CE5D1
INNER_SBB_VA = 0x26CE5D9
STRIDE_VAS = (0x26CE557, 0x26CE55E)
RECORD_SITES = (
    (0x26CE570, "4989fa49890a4d8942084d894a10", "write"),
    (0x26CE57E, "4883c0204883c220", "step"),
    (0x26CE586, "4839f0745d", "step"),
    (0x26CE58B, "488b084c8b4008", "read"),
    (0x26CE59F, "4c8b4810", "read"),
    (0x26CE5B0, "420f28441fe0420f284c1ff0420f294c1f10420f29041f", "write"),
)
MODEL_PAIRS = (
    (0, 0, 0, 0, 0),
    (0, 1, 0, 0, 1),
    (0, 0, 0, 1, -1),
    (1, 0, 0, 18446744073709551615, 1),
    (18446744073709551615, 18446744073709551615,
     18446744073709551615, 18446744073709551614, 1),
)
MODEL_RECORDS = ((0, 5, "a"), (0, 3, "b"), (0, 5, "c"), (0, 1, "d"), (0, 3, "e"))
MODEL_ORDER = ("d", "b", "e", "a", "c")
LIMITS = (
    "Static byte evidence only. The helper is not executed. The external method "
    "identity, a complete reward algorithm and the ordering behaviour of paths "
    "other than the observed small-input path are not inferred. The fourth qword "
    "of each 32-byte record is not shown to follow its record or to be meaningful "
    "padding. The FDE limits are compared with the recorded window constants and "
    "are not re-parsed from .eh_frame by the checker."
)
_HEX_INT = re.compile(r"^0x(?:0|[1-9a-f][0-9a-f]*)$")
_HEX_BYTES = re.compile(r"^(?:[0-9a-f]{2})+$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_MANIFEST_LINE = re.compile(r"^([0-9a-f]{64})  (README\.md|evidence\.json)$")
_U64 = 1 << 64


class CheckError(AssertionError):
    """Raised when a recorded value disagrees with the pinned target bytes."""


def require(condition, message):
    if type(condition) is not bool:
        raise CheckError('require condition must be exact bool')
    if type(message) is not str:
        raise CheckError('require message must be exact str')
    if not condition:
        raise CheckError(message)


def _exact_int(value, name, low=0, high=None):
    require(type(value) is int, "%s is not an exact integer" % name)
    require(value >= low, "%s is below %d" % (name, low))
    if high is not None:
        require(value <= high, "%s exceeds %d" % (name, high))
    return value


def _exact_bytes(value, name):
    require(type(value) is bytes, "%s is not exact bytes" % name)
    return value


def digest(data):
    return hashlib.sha256(_exact_bytes(data, "digest input")).hexdigest()


def as_int(value):
    """Read a recorded address: an exact int or canonical lowercase 0x hex."""
    if type(value) is int:
        require(value >= 0, "recorded address is negative")
        return value
    require(type(value) is str and bool(_HEX_INT.match(value)),
            "recorded address %r is not canonical 0x hex" % (value,))
    return _strict_int_base16(value)


def hex_bytes(value, name="recorded bytes"):
    require(type(value) is str and bool(_HEX_BYTES.match(value)),
            "%s %r is not canonical lowercase hex" % (name, value))
    return bytes.fromhex(value)


def _exact_keys(record, keys, name):
    require(type(record) is dict, "%s is not a JSON object" % name)
    require(set(record) == set(keys),
            "%s keys %r are not exactly %r" % (name, sorted(record), sorted(keys)))
    return record


def _exact_str(value, name):
    require(type(value) is str and bool(value), "%s is not a non-empty string" % name)
    return value


def hexdump(label, base, buf, width=16):
    _exact_str(label, "hexdump label")
    _exact_int(base, "hexdump base")
    _exact_bytes(buf, "hexdump buffer")
    _exact_int(width, "hexdump width", 1, 64)
    lines = []
    for offset in range(0, len(buf), width):
        chunk = buf[offset:offset + width]
        text = " ".join("%02x" % byte for byte in chunk)
        lines.append("%s 0x%08x  %s" % (label, base + offset, text))
    return lines


def _segment_records(data):
    """Validate the ELF identity and return every PT_LOAD record."""
    _exact_bytes(data, "target image")
    require(len(data) >= 64, "target is shorter than an ELF64 header")
    require(data[:4] == b"\x7fELF", "target is not an ELF image")
    require(data[4] == 2 and data[5] == 1, "target is not ELF64 little-endian")
    require(data[6] == 1, "target ELF identification version is not 1")
    require(data[7] in (0, 3), "target OSABI is not System V / GNU/Linux")
    require(data[8] == 0, "target ABI version is not 0")
    require(data[9:16] == b"\x00" * 7, "target ELF identification padding is not zero")
    e_type, e_machine, e_version = struct.unpack_from("<HHI", data, 16)
    require(e_type in (2, 3), "target is not an executable / shared object")
    require(e_machine == 0x3E, "target machine is not x86-64")
    require(e_version == 1, "target ELF version is not 1")
    phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_flags = struct.unpack_from("<I", data, 0x30)[0]
    ehsize, phentsize, phnum = struct.unpack_from("<HHH", data, 0x34)
    require(e_flags == 0, "target ELF flags are not zero")
    require(ehsize == 64, "target ELF header size is not 64")
    require(phentsize == 56, "target program header entry size is not 56")
    require(0 < phnum < 0xFFFF, "target program header count is not a plain count")
    require(phoff >= 64 and phoff % 8 == 0, "target program header offset is unaligned")
    require(phoff + phnum * phentsize <= len(data),
            "target program header table overruns the file")
    segments = []
    for index in range(phnum):
        offset = phoff + index * phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
            struct.unpack_from("<IIQQQQQQ", data, offset)
        if p_type != 1:
            continue
        require(p_flags & ~0x7 == 0 and bool(p_flags & 0x4),
                "PT_LOAD flags are not a readable subset of R/W/X")
        require(p_filesz > 0, "PT_LOAD segment is empty")
        require(p_filesz <= p_memsz, "PT_LOAD file size exceeds its memory size")
        require(p_offset + p_filesz <= len(data),
                "PT_LOAD segment overruns the file")
        require(p_vaddr + p_memsz < _U64, "PT_LOAD virtual extent wraps")
        require(p_align in (0, 1) or (p_align & (p_align - 1)) == 0,
                "PT_LOAD alignment is not a power of two")
        if p_align > 1:
            require(p_vaddr % p_align == p_offset % p_align,
                    "PT_LOAD vaddr/offset are not congruent modulo alignment")
        segments.append({
            "offset": p_offset, "vaddr": p_vaddr, "filesz": p_filesz,
            "memsz": p_memsz, "flags": p_flags, "paddr": p_paddr,
        })
    require(bool(segments), "target has no file-backed PT_LOAD segment")
    ordered = sorted(segments, key=lambda seg: seg["vaddr"])
    for previous, current in zip(ordered, ordered[1:]):
        require(previous["vaddr"] + previous["filesz"] <= current["vaddr"],
                "PT_LOAD segments overlap in virtual memory")
    return segments


def load_segments(data):
    return [(seg["offset"], seg["vaddr"], seg["filesz"])
            for seg in _segment_records(data)]


def read_va(data, segments, va, length):
    _exact_bytes(data, "target image")
    _exact_int(va, "read VA")
    _exact_int(length, "read length", 1)
    matches = []
    for segment in segments:
        require(type(segment) is tuple and len(segment) == 3,
                "segment record is not an (offset, vaddr, filesz) triple")
        p_offset, p_vaddr, p_filesz = segment
        _exact_int(p_offset, "segment offset")
        _exact_int(p_vaddr, "segment vaddr")
        _exact_int(p_filesz, "segment file size")
        require(p_offset + p_filesz <= len(data), "segment overruns the file")
        if p_vaddr <= va and va + length <= p_vaddr + p_filesz:
            matches.append(data[p_offset + (va - p_vaddr):
                                p_offset + (va - p_vaddr) + length])
    require(bool(matches), "VA 0x%x..0x%x is not file-backed" % (va, va + length))
    require(len(matches) == 1,
            "VA 0x%x..0x%x is backed by overlapping segments" % (va, va + length))
    require(len(matches[0]) == length, "VA read is short")
    return matches[0]


def _read_exec_va(data, records, va, length):
    """Read a VA that must sit in one readable, executable, non-writable load."""
    _exact_int(va, "read VA")
    _exact_int(length, "read length", 1)
    matches = [seg for seg in records
               if seg["vaddr"] <= va and va + length <= seg["vaddr"] + seg["filesz"]]
    require(len(matches) == 1,
            "VA 0x%x..0x%x is not in exactly one PT_LOAD segment" % (va, va + length))
    seg = matches[0]
    require(bool(seg["flags"] & 0x1) and not seg["flags"] & 0x2,
            "VA 0x%x is not in a readable executable non-writable segment" % va)
    start = seg["offset"] + (va - seg["vaddr"])
    return data[start:start + length]


def skip_prefixes(buf, offset):
    """Return (rex, opcode_index) for a prefix-free site.

    The recorded sites carry at most one REX byte immediately before the
    opcode. Any legacy prefix (operand/address size, LOCK, REP, segment
    override) changes the instruction the bytes spell, and a REX separated
    from its opcode is not a REX at all, so both are refused rather than
    skipped over.
    """
    _exact_bytes(buf, "instruction buffer")
    _exact_int(offset, "instruction offset")
    require(offset < len(buf), "instruction site is outside the window")
    byte = buf[offset]
    require(byte not in PREFIXES,
            "instruction at window offset 0x%x carries a legacy prefix" % offset)
    if 0x40 <= byte <= 0x4F:
        require(offset + 1 < len(buf),
                "truncated instruction at window offset 0x%x" % offset)
        require(buf[offset + 1] not in PREFIXES and not 0x40 <= buf[offset + 1] <= 0x4F,
                "REX at window offset 0x%x is not immediately before its opcode" % offset)
        return byte, offset + 1
    return None, offset


def operand_bits(rex):
    if rex is None:
        return 32
    _exact_int(rex, "REX prefix", 0x40, 0x4F)
    return 64 if rex & 0x08 else 32


def _modrm_end(buf, opcode_index, name):
    """End offset (exclusive) of a complete ModRM/SIB/displacement operand."""
    index = opcode_index + 1
    require(index < len(buf), "%s site has no ModRM byte" % name)
    modrm = buf[index]
    index += 1
    mod, rm = modrm >> 6, modrm & 7
    require(mod != 3, "%s site operand is a register, not the recorded memory form" % name)
    if rm == 4:  # SIB byte follows
        require(index < len(buf), "%s site has no SIB byte" % name)
        sib = buf[index]
        index += 1
        if mod == 0 and (sib & 7) == 5:
            index += 4  # disp32 with no base
        elif mod == 1:
            index += 1
        elif mod == 2:
            index += 4
    elif mod == 0 and rm == 5:
        index += 4  # RIP-relative disp32
    elif mod == 1:
        index += 1
    elif mod == 2:
        index += 4
    require(index <= len(buf),
            "%s site displacement overruns the window" % name)
    return index


def _compare_site(window, base_va, va, opcode, name):
    offset = va - base_va
    require(0 <= offset < len(window), "%s site is outside the window" % name)
    rex, index = skip_prefixes(window, offset)
    require(window[index] == opcode,
            "%s site opcode 0x%02x is not the recorded 0x%02x form"
            % (name, window[index], opcode))
    require(rex is not None and bool(rex & 0x08),
            "%s site does not carry REX.W (64-bit operand)" % name)
    end = _modrm_end(window, index, name)
    return rex, index, end


def inspect_comparison(window, base_va, cmp_va, sbb_va, jae_va):
    """Derive the cmp/sbb/jae comparison pattern from the window bytes."""
    _exact_bytes(window, "window")
    _exact_int(base_va, "window base")
    for name, va in (("cmp", cmp_va), ("sbb", sbb_va), ("jae", jae_va)):
        _exact_int(va, "%s VA" % name)
    require(cmp_va < sbb_va < jae_va,
            "cmp/sbb/jae sites are not in window order")
    rex_cmp, cmp_index, cmp_end = _compare_site(window, base_va, cmp_va, 0x3B, "cmp")
    rex_sbb, sbb_index, sbb_end = _compare_site(window, base_va, sbb_va, 0x1B, "sbb")
    require(base_va + cmp_end <= sbb_va, "cmp site overruns the sbb site")
    require(base_va + sbb_end <= jae_va, "sbb site overruns the jae site")
    jae_off = jae_va - base_va
    require(0 <= jae_off < len(window), "jae site is outside the window")
    rex_jae, jae_index = skip_prefixes(window, jae_off)
    require(rex_jae is None, "jae site carries a REX prefix")
    jae_opcode = window[jae_index]
    if jae_opcode == 0x73:
        require(jae_index + 1 < len(window), "truncated short jae")
        displacement = struct.unpack_from("<b", window, jae_index + 1)[0]
        size = 2
    elif jae_opcode == 0x0F and jae_index + 1 < len(window) and window[jae_index + 1] == 0x83:
        require(jae_index + 5 < len(window), "truncated near jae")
        displacement = struct.unpack_from("<i", window, jae_index + 2)[0]
        size = 6
    else:
        raise CheckError("jae site opcode 0x%02x is not JAE/JNB" % jae_opcode)
    target = jae_va + size + displacement
    return {
        "cmp_index": cmp_index,
        "sbb_index": sbb_index,
        "jae_index": jae_index,
        "cmp_opcode": window[cmp_index],
        "sbb_opcode": window[sbb_index],
        "jae_opcode": jae_opcode,
        "operand_width_bits": operand_bits(rex_cmp) * 2,
        "jae_target": target,
        "cmp_end": cmp_end,
        "sbb_end": sbb_end,
        "jae_end": jae_index + size,
    }


def inspect_back_edge(window, base_va, va):
    _exact_bytes(window, "window")
    _exact_int(base_va, "window base")
    _exact_int(va, "back edge VA")
    offset = va - base_va
    require(0 <= offset < len(window), "back edge is outside the window")
    rex, index = skip_prefixes(window, offset)
    require(rex is None, "back edge carries a REX prefix")
    opcode = window[index]
    require(opcode == 0x72,
            "back edge opcode 0x%02x is not JB (unsigned borrow)" % opcode)
    require(index + 1 < len(window), "truncated short branch")
    displacement = struct.unpack_from("<b", window, index + 1)[0]
    target = va + 2 + displacement
    require(target < va, "branch at 0x%x does not point backward" % va)
    require(base_va <= target < base_va + len(window),
            "back edge target leaves the window")
    return target


def decode_stride_shift(raw):
    """Decode a `shl r64, imm8` instruction and return its byte stride."""
    _exact_bytes(raw, "stride site bytes")
    require(len(raw) == 4, "stride site is not a four-byte shift instruction")
    require(raw[0] == 0x48, "stride site does not carry the REX.W prefix")
    require(raw[1] == 0xC1, "stride site is not a shift with an 8-bit immediate")
    modrm = raw[2]
    require((modrm >> 6) == 3, "stride shift does not use a register operand")
    require(((modrm >> 3) & 7) == 4, "stride shift is not SHL")
    shift = raw[3]
    require(shift < 64, "stride shift amount is outside the 64-bit range")
    return 1 << shift


def _site_list(window, base_va, sites, keys, name):
    _exact_bytes(window, "window")
    _exact_int(base_va, "window base")
    require(type(sites) is list and bool(sites), "no %s site is recorded" % name)
    parsed = []
    for site in sites:
        _exact_keys(site, keys, "%s site" % name)
        va = as_int(site["va"])
        raw = hex_bytes(site["bytes_hex"], "%s site bytes" % name)
        offset = va - base_va
        require(0 <= offset and offset + len(raw) <= len(window),
                "%s site 0x%x is outside the window" % (name, va))
        require(window[offset:offset + len(raw)] == raw,
                "%s site 0x%x bytes differ from the target" % (name, va))
        parsed.append((va, raw, site))
    for (prev_va, prev_raw, _), (va, _raw, _) in zip(parsed, parsed[1:]):
        require(prev_va + len(prev_raw) <= va,
                "%s sites are not sorted and non-overlapping" % name)
    return parsed


def validate_stride(window, base_va, sites):
    seen = []
    for va, raw, _site in _site_list(window, base_va, sites,
                                     ("va", "bytes_hex"), "stride"):
        stride = decode_stride_shift(raw)
        require(stride == STRIDE_BYTES,
                "stride site 0x%x shifts by %d bytes, not %d" % (va, stride, STRIDE_BYTES))
        seen.append(va)
    return seen


def validate_record_sites(window, base_va, sites):
    spans = []
    for va, raw, site in _site_list(window, base_va, sites,
                                    ("va", "bytes_hex", "kind"), "record"):
        require(site["kind"] in SITE_KINDS,
                "record site 0x%x kind is not read/write/step" % va)
        spans.append((va, va + len(raw)))
    return spans


def _limb(value, name):
    return _exact_int(value, name, 0, _U64 - 1)


def compare_u128(hi_a, lo_a, hi_b, lo_b):
    left = (_limb(hi_a, "hi_a") << 64) | _limb(lo_a, "lo_a")
    right = (_limb(hi_b, "hi_b") << 64) | _limb(lo_b, "lo_b")
    if left < right:
        return -1
    if left > right:
        return 1
    return 0


def stable_insertion_order(records):
    require(type(records) is list, "model records are not a list")
    parsed = []
    labels = set()
    for record in records:
        require(type(record) in (list, tuple) and len(record) == 3,
                "model record is not a (hi, lo, label) triple")
        hi, lo, label = record
        _limb(hi, "model record hi")
        _limb(lo, "model record lo")
        _exact_str(label, "model record label")
        require(label not in labels, "model record label %r is duplicated" % label)
        labels.add(label)
        parsed.append((hi, lo, label))
    ordered = []
    for record in parsed:
        position = len(ordered)
        while position > 0:
            previous = ordered[position - 1]
            if compare_u128(previous[0], previous[1], record[0], record[1]) <= 0:
                break
            position -= 1
        ordered.insert(position, record)
    return [record[2] for record in ordered]


def expect_rejected(label, func):
    try:
        func()
    except CheckError:
        return
    raise CheckError("corruption control not detected: %s" % label)


def _no_duplicates(pairs):
    record = {}
    for key, value in pairs:
        require(key not in record, "evidence JSON duplicates key %r" % key)
        record[key] = value
    return record


def _reject_constant(name):
    raise CheckError("evidence JSON carries the non-JSON constant %s" % name)


def _reject_float(text):
    raise CheckError("evidence JSON carries the float spelling %s" % text)


def load_evidence(evidence_path):
    """Read the packet evidence as strict JSON (no dup keys, floats or NaN)."""
    require(evidence_path.is_file(), "packet evidence file is missing: %s" % evidence_path)
    raw = evidence_path.read_bytes()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CheckError("packet evidence is not UTF-8: %s" % exc)
    try:
        evidence = json.loads(text, object_pairs_hook=_no_duplicates,
                              parse_constant=_reject_constant,
                              parse_float=_reject_float)
    except CheckError:
        raise
    except ValueError as exc:
        raise CheckError("packet evidence is not strict JSON: %s" % exc)
    require(type(evidence) is dict, "packet evidence is not a JSON object")
    return evidence, raw


def verify_manifest(evidence_path, evidence_raw):
    """Verify MANIFEST.sha256 digests over the packet README and evidence."""
    manifest_path = evidence_path.parent / "MANIFEST.sha256"
    require(manifest_path.is_file(), "packet manifest is missing: %s" % manifest_path)
    try:
        text = manifest_path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CheckError("packet manifest is not UTF-8: %s" % exc)
    require(text.endswith("\n") and "\r" not in text,
            "packet manifest is not LF-terminated lines")
    entries = {}
    for line in text[:-1].split("\n"):
        match = _MANIFEST_LINE.match(line)
        require(bool(match), "packet manifest line %r is not a canonical digest entry" % line)
        require(match.group(2) not in entries,
                "packet manifest duplicates %s" % match.group(2))
        entries[match.group(2)] = match.group(1)
    require(set(entries) == {"README.md", "evidence.json"},
            "packet manifest does not cover exactly README.md and evidence.json")
    require(entries["evidence.json"] == digest(evidence_raw),
            "packet manifest evidence.json digest is stale")
    readme_path = evidence_path.parent / "README.md"
    require(readme_path.is_file(), "packet README is missing: %s" % readme_path)
    require(entries["README.md"] == digest(readme_path.read_bytes()),
            "packet manifest README.md digest is stale")


def _recorded_site(record, window, name):
    _exact_keys(record, ("va", "bytes_hex"), "%s site" % name)
    va = as_int(record["va"])
    raw = hex_bytes(record["bytes_hex"], "%s site bytes" % name)
    offset = va - WINDOW_START
    require(0 <= offset and offset + len(raw) <= len(window),
            "%s site 0x%x is outside the window" % (name, va))
    require(window[offset:offset + len(raw)] == raw,
            "%s site 0x%x bytes differ from the target" % (name, va))
    return va, raw


def validate_evidence(evidence, window, callsite):
    """Validate the recorded packet identity against the derived bytes."""
    _exact_bytes(window, "window")
    _exact_bytes(callsite, "call site bytes")
    require(len(window) == WINDOW_END - WINDOW_START, "window length differs")
    require(len(callsite) == 5, "call site is not five bytes")
    _exact_keys(evidence,
                ("target", "fde", "caller", "window", "comparison", "loop",
                 "stride", "records", "model", "limits"),
                "evidence")

    identity = _exact_keys(evidence["target"],
                           ("sha256", "size", "release", "platform"), "target")
    require(type(identity["sha256"]) is str and bool(_DIGEST.match(identity["sha256"])),
            "recorded target digest is not canonical hex")
    require(identity["sha256"] == TARGET_SHA256,
            "recorded target digest differs from the pinned digest")
    require(_exact_int(identity["size"], "recorded target size") == TARGET_SIZE,
            "recorded target size differs")
    require(identity["release"] == "node #115", "recorded target release differs")
    require(identity["platform"] == "linux-x86-64",
            "recorded target platform differs")

    fde = _exact_keys(evidence["fde"],
                      ("index", "pc_start", "pc_end", "derivation", "note"), "fde")
    require(as_int(fde["pc_start"]) == WINDOW_START, "recorded FDE start differs")
    require(as_int(fde["pc_end"]) == WINDOW_END, "recorded FDE end differs")
    require(fde["index"] == "0009c51c", "recorded FDE index differs")
    require(fde["derivation"] == "recorded-readelf",
            "recorded FDE derivation is not the explicit recorded-readelf limitation")
    _exact_str(fde["note"], "recorded FDE note")

    caller = _exact_keys(evidence["caller"],
                         ("call_va", "bytes_hex", "call_target", "note"), "caller")
    require(as_int(caller["call_va"]) == CALLER_CALL, "recorded call site differs")
    require(hex_bytes(caller["bytes_hex"], "call site bytes") == callsite,
            "call site bytes differ")
    require(callsite == CALL_BYTES, "call site bytes are not the recorded call")
    relative = struct.unpack_from("<i", callsite, 1)[0]
    target_va = CALLER_CALL + 5 + relative
    require(target_va == CALL_TARGET, "call target 0x%x is not the helper entry" % target_va)
    require(as_int(caller["call_target"]) == target_va, "recorded call target differs")
    _exact_str(caller["note"], "recorded caller note")

    recorded_window = _exact_keys(evidence["window"],
                                  ("start", "end", "length", "sha256", "stride_bytes"),
                                  "window")
    require(as_int(recorded_window["start"]) == WINDOW_START,
            "recorded window start differs")
    require(as_int(recorded_window["end"]) == WINDOW_END, "recorded window end differs")
    require(_exact_int(recorded_window["length"], "recorded window length") == len(window),
            "recorded window length differs")
    require(type(recorded_window["sha256"]) is str
            and bool(_DIGEST.match(recorded_window["sha256"])),
            "recorded window digest is not canonical hex")
    require(recorded_window["sha256"] == digest(window),
            "recorded window digest differs")
    require(recorded_window["sha256"] == WINDOW_SHA256,
            "recorded window digest is not the pinned window digest")
    require(_exact_int(recorded_window["stride_bytes"], "recorded stride") == STRIDE_BYTES,
            "recorded stride is not 32")

    comparison = _exact_keys(evidence["comparison"],
                             ("operand_width_bits", "cmp", "sbb", "jae", "note"),
                             "comparison")
    cmp_va, _ = _recorded_site(comparison["cmp"], window, "cmp")
    sbb_va, _ = _recorded_site(comparison["sbb"], window, "sbb")
    jae = _exact_keys(comparison["jae"], ("va", "bytes_hex", "target"), "jae site")
    jae_va = as_int(jae["va"])
    jae_raw = hex_bytes(jae["bytes_hex"], "jae site bytes")
    jae_offset = jae_va - WINDOW_START
    require(0 <= jae_offset and jae_offset + len(jae_raw) <= len(window),
            "jae site 0x%x is outside the window" % jae_va)
    require(window[jae_offset:jae_offset + len(jae_raw)] == jae_raw,
            "jae site 0x%x bytes differ from the target" % jae_va)
    require((cmp_va, sbb_va, jae_va) == (CMP_VA, SBB_VA, JAE_VA),
            "recorded comparison sites are not the pinned sites")
    derived = inspect_comparison(window, WINDOW_START, cmp_va, sbb_va, jae_va)
    require(_exact_int(comparison["operand_width_bits"], "operand width") == 128,
            "recorded operand width is not 128 bits")
    require(derived["operand_width_bits"] == comparison["operand_width_bits"],
            "derived operand width %d differs from the record" % derived["operand_width_bits"])
    require(as_int(jae["target"]) == derived["jae_target"],
            "derived jae target 0x%x differs from the record" % derived["jae_target"])
    require(derived["jae_target"] == JAE_TARGET,
            "jae does not branch to the recorded advance step")
    _exact_str(comparison["note"], "recorded comparison note")

    loop = _exact_keys(evidence["loop"],
                       ("back_branch", "inner_comparison", "note"), "loop")
    back = _exact_keys(loop["back_branch"], ("va", "bytes_hex", "target"),
                       "back branch")
    back_va = as_int(back["va"])
    back_raw = hex_bytes(back["bytes_hex"], "back branch bytes")
    back_offset = back_va - WINDOW_START
    require(0 <= back_offset and back_offset + len(back_raw) <= len(window),
            "back branch is outside the window")
    require(window[back_offset:back_offset + len(back_raw)] == back_raw,
            "back branch bytes differ from the target")
    require(back_va == BACK_VA, "recorded back branch is not the pinned site")
    back_target = inspect_back_edge(window, WINDOW_START, back_va)
    require(back_target == as_int(back["target"]),
            "derived back edge target differs")
    require(back_target == BACK_TARGET,
            "back edge does not return to the recorded shift block")
    inner = _exact_keys(loop["inner_comparison"], ("cmp", "sbb"), "inner comparison")
    inner_cmp_va, _ = _recorded_site(inner["cmp"], window, "inner cmp")
    inner_sbb_va, _ = _recorded_site(inner["sbb"], window, "inner sbb")
    require((inner_cmp_va, inner_sbb_va) == (INNER_CMP_VA, INNER_SBB_VA),
            "recorded inner comparison sites are not the pinned sites")
    require(back_target < inner_cmp_va < inner_sbb_va < back_va,
            "inner comparison is outside the inner insertion loop")
    _compare_site(window, WINDOW_START, inner_cmp_va, 0x3B, "inner cmp")
    _compare_site(window, WINDOW_START, inner_sbb_va, 0x1B, "inner sbb")
    _exact_str(loop["note"], "recorded loop note")

    records = _exact_keys(evidence["records"],
                          ("stride_bytes", "moved_span_bytes", "held_write_bytes",
                           "sites", "note"),
                          "records")
    require(_exact_int(records["stride_bytes"], "record stride") == STRIDE_BYTES,
            "record stride is not 32")
    require(_exact_int(records["moved_span_bytes"], "moved span") == STRIDE_BYTES,
            "vector move span is not one complete 32-byte record")
    require(_exact_int(records["held_write_bytes"], "held write") == HELD_WRITE_BYTES,
            "final held-record write is not the three qwords (24 bytes)")
    stride = _exact_keys(evidence["stride"], ("sites", "note"), "stride")
    require(tuple(validate_stride(window, WINDOW_START, stride["sites"])) == STRIDE_VAS,
            "recorded stride sites are not the pinned sites")
    _exact_str(stride["note"], "recorded stride note")
    spans = validate_record_sites(window, WINDOW_START, records["sites"])
    recorded_sites = tuple(
        (as_int(site["va"]), site["bytes_hex"], site["kind"])
        for site in records["sites"])
    require(recorded_sites == RECORD_SITES,
            "recorded record sites are not the pinned sites")
    require(spans == [(va, va + len(bytes.fromhex(raw)))
                       for va, raw, _kind in RECORD_SITES],
            "record site spans differ")
    _exact_str(records["note"], "recorded records note")

    model = _exact_keys(evidence["model"], ("pairs", "stability", "note"), "model")
    pairs = model["pairs"]
    require(type(pairs) is list, "model pairs are not a list")
    parsed_pairs = []
    for pair in pairs:
        require(type(pair) is list and len(pair) == 5,
                "model pair is not a five-element list")
        hi_a, lo_a, hi_b, lo_b, relation = pair
        _exact_int(relation, "model relation", -1, 1)
        derived_relation = compare_u128(hi_a, lo_a, hi_b, lo_b)
        require(derived_relation == relation,
                "model relation for (%d,%d)/(%d,%d) is not %d"
                % (hi_a, lo_a, hi_b, lo_b, relation))
        parsed_pairs.append(tuple(pair))
    require(tuple(parsed_pairs) == MODEL_PAIRS,
            "model pairs are not the recorded boundary pairs")
    stability = _exact_keys(model["stability"], ("records", "order"), "stability")
    require(type(stability["records"]) is list
            and [tuple(item) if type(item) is list else item
                 for item in stability["records"]] == list(MODEL_RECORDS),
            "model stability records are not the recorded records")
    derived_order = stable_insertion_order(stability["records"])
    require(type(stability["order"]) is list
            and all(type(item) is str for item in stability["order"]),
            "model stability order is not a list of labels")
    require(derived_order == stability["order"],
            "stable insertion order %r differs from the record" % (derived_order,))
    require(tuple(derived_order) == MODEL_ORDER,
            "stable insertion order is not the recorded order")
    _exact_str(model["note"], "recorded model note")
    require(evidence["limits"] == LIMITS, "recorded limits differ")
    return derived


def check(root, evidence_path, out=print):
    target_path = root / TARGET_REL
    require(target_path.is_file(), "pinned target is missing: %s" % target_path)
    data = target_path.read_bytes()
    require(len(data) == TARGET_SIZE, "target size %d is not %d" % (len(data), TARGET_SIZE))
    require(digest(data) == TARGET_SHA256, "target SHA-256 is not the pinned node #115 digest")
    records = _segment_records(data)
    window = _read_exec_va(data, records, WINDOW_START, WINDOW_END - WINDOW_START)
    callsite = _read_exec_va(data, records, CALLER_CALL, 5)
    for line in hexdump("window", WINDOW_START, window):
        out(line)
    out("caller 0x%08x  %s" % (CALLER_CALL, " ".join("%02x" % byte for byte in callsite)))
    out("window length %d, sha256 %s" % (len(window), digest(window)))
    out("LIMIT: " + FDE_LIMIT)
    require(digest(window) == WINDOW_SHA256,
            "window digest is not the pinned window digest")

    evidence, evidence_raw = load_evidence(evidence_path)
    derived = validate_evidence(evidence, window, callsite)
    cmp_va, sbb_va, jae_va = CMP_VA, SBB_VA, JAE_VA

    mutated = bytearray(window)
    mutated[derived["cmp_index"]] ^= 0xFF
    expect_rejected("cmp opcode",
                    lambda: inspect_comparison(bytes(mutated), WINDOW_START, cmp_va, sbb_va, jae_va))
    mutated = bytearray(window)
    mutated[derived["sbb_index"]] ^= 0xFF
    expect_rejected("sbb opcode",
                    lambda: inspect_comparison(bytes(mutated), WINDOW_START, cmp_va, sbb_va, jae_va))
    mutated = bytearray(window)
    mutated[derived["jae_index"]] = 0x90
    expect_rejected("jae opcode",
                    lambda: inspect_comparison(bytes(mutated), WINDOW_START, cmp_va, sbb_va, jae_va))
    first_stride = evidence["stride"]["sites"][0]
    stride_offset = as_int(first_stride["va"]) - WINDOW_START
    mutated = bytearray(window)
    mutated[stride_offset + len(hex_bytes(first_stride["bytes_hex"])) - 1] = 0x21
    expect_rejected("stride immediate",
                    lambda: validate_stride(bytes(mutated), WINDOW_START, evidence["stride"]["sites"]))
    bad_stride = bytearray(hex_bytes(first_stride["bytes_hex"]))
    bad_stride[-1] = 0x21
    expect_rejected("stride shift amount",
                    lambda: require(decode_stride_shift(bytes(bad_stride)) == STRIDE_BYTES,
                                    "mutated stride shift still yields 32 bytes"))
    mutated_call = bytearray(callsite)
    mutated_call[1] ^= 0x01
    mutated_relative = struct.unpack_from("<i", mutated_call, 1)[0]
    expect_rejected("call displacement",
                    lambda: require(CALLER_CALL + 5 + mutated_relative == CALL_TARGET,
                                    "mutated call displacement still resolves to the helper"))

    verify_manifest(evidence_path, evidence_raw)
    require(digest(data) == TARGET_SHA256, "target bytes changed during the check")
    out("comparison width %d bits, jae target 0x%08x" % (derived["operand_width_bits"], derived["jae_target"]))
    return derived


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".")
    parser.add_argument("--evidence", default=None)
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    evidence_path = Path(args.evidence) if args.evidence else root / PACKET_REL / "evidence.json"
    try:
        check(root, evidence_path)
    except CheckError as exc:
        print("FAIL: %s" % exc, file=sys.stderr)
        return 1
    print("PASS: small-input ordering packet re-derived from the pinned target")
    return 0


if __name__ == "__main__":
    sys.exit(main())
