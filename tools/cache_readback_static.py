#!/usr/bin/env python3
"""Static census of every reader of the node #115 three-word cache.

The merged RE-002 cache-publication packet pinned the publication
suffix of the refresh helper 0x5cadd50: the three words

    C0 = A | H,  C1 = ((B << 1) | (A >> 63)) | H,  C2 = (B >> 62) | H

are stored through the base pointer held in relocated slot
0x64dfa60 (RELATIVE addend 0x6500098, the first cache word in .bss).
PR #2474 attributed the XCR0-driven fields of A and B and PR #2484
completed the A/B field map; both leave open who reads the published
words back.  This producer answers that question for the whole
binary:

* it censuses every RIP-relative reference in every executable
  section to the cache slot, to the refresh slot and directly to the
  three cache words, plus every movabs materialisation of those
  addresses, every direct (E8) call to the refresh helper, and every
  relocation whose addend names a cache word;
* it assigns each referencing instruction to its owning FDE and
  validates the site against GNU objdump output (the instruction must
  start at a decoded boundary and its operand target must equal the
  censused address);
* inside each owner body it runs a bounded linear value tracking of
  the cache base pointer and of each loaded word, recording every
  bit-consuming use (mask tests, bt, sign tests, mask/shift
  extractions), the zero/refresh checks, and any forwarding of a
  word (store, call argument, return) that happens without a bit
  test, so a consumer that forwards a word untested is named with
  its forwarding target as the boundary.

No captured code is executed.  The whole capture is authenticated by
size and SHA-256 before any analysis; GNU tools receive a private
byte-identical snapshot whose path is replaced by
``<authenticated-node115>`` in retained text.
"""

import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
def _strip_strict(text, side="both"):
    """strip()/lstrip()/rstrip() refusing exotic whitespace padding.

    Built-in str.strip() with no argument also strips exotic Unicode
    whitespace -- \\v, \\f, \\x1c-\\x1f, \\x85, \\xa0, \\u1680,
    \\u2000-\\u200a, \\u2028, \\u2029, \\u202f, \\u205f and \\u3000
    (bytes.strip() also strips \\v and \\f) -- not only canonical
    space/tab/CR/LF. The evidence/manifest text trimmed in this tool
    is canonical ASCII text, so exotic padding around a record is
    silently eaten and the record is accepted as canonical instead
    of failing. Reject exotic whitespace in the padding being
    stripped; canonical text (and exotic characters in the interior,
    which strip() never touched) behaves exactly as strip() did.
    """
    if isinstance(text, str):
        exotic = ("\v\f\x1c\x1d\x1e\x1f\x85\xa0\u1680"
                  "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007"
                  "\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000")
        lead = text[:len(text) - len(text.lstrip())]
        tail = text[len(text.rstrip()):]
        padding = (lead if side in ("both", "left") else "") + \
            (tail if side in ("both", "right") else "")
        bad = [ch for ch in padding if ch in exotic]
        if bad:
            raise ValueError(
                "text is padded with exotic whitespace %r; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return text.lstrip(" \t\r\n")
        if side == "right":
            return text.rstrip(" \t\r\n")
        return text.strip(" \t\r\n")
    if isinstance(text, (bytes, bytearray)):
        raw = bytes(text)
        lead = raw[:len(raw) - len(raw.lstrip())]
        tail = raw[len(raw.rstrip()):]
        padding = (lead if side in ("both", "left") else b"") + \
            (tail if side in ("both", "right") else b"")
        bad = [b for b in padding if b in (0x0B, 0x0C)]
        if bad:
            raise ValueError(
                "bytes are padded with exotic whitespace 0x%02x; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return raw.lstrip(b" \t\r\n")
        if side == "right":
            return raw.rstrip(b" \t\r\n")
        return raw.strip(b" \t\r\n")
    if side == "left":
        return text.lstrip()
    if side == "right":
        return text.rstrip()
    return text.strip()




ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 105896032

SLOT_PTR = 0x64DFA60          # relocated slot holding the cache base pointer
SLOT_REFRESH = 0x64DFA68      # relocated slot holding the refresh helper address
CACHE_BASE = 0x6500098        # .bss address of C0
WORD_VAS = (CACHE_BASE, CACHE_BASE + 8, CACHE_BASE + 16)
WORD_NAMES = ("C0", "C1", "C2")
HELPER = (0x5CADD50, 0x5CAE3DA)     # refresh helper / publisher (merged packet)
SELECTOR = (0x160BEE0, 0x160BF68)   # runtime-tag selector (merged packet)
XCR0_LEAF = (0x5CAE3E0, 0x5CAE3ED)

# Field attribution for every bit a consumer can test, translated
# from PR #2484's completed A/B field map through the merged
# publication equations (C0 bit i = A bit i for i < 63, C0 bit 63 =
# the constant H marker; C1 bit 0 = A bit 63, C1 bit j = B bit j-1
# for 1 <= j <= 62, C1 bit 63 = H; C2 bits 0-1 = B bits 62-63,
# C2 bit 63 = H, C2 bits 2-62 are constant zero).  Only bits that
# are actually tested need an entry; analyse() fails closed if a
# tested bit has no entry here.
DRIVERS = {
    "C09": "cpuid leaf 1 ecx bit 9",
    "C010": "cpuid leaf 1 ecx bit 19",
    "C011": "cpuid leaf 1 ecx bit 20",
    "C014": "cpuid leaf 1 ecx bit 28, gated by xcr0 bits 1,2 "
            "fall-through (pr #2474 stage 3a)",
    "C015": "cpuid leaf 7 subleaf 0 ebx bit 5, gated by xcr0 bits 1,2 "
            "fall-through (pr #2474 stage 3a)",
    "C019": "cpuid leaf 7 subleaf 0 ebx bit 16, gated by "
            "(xcr0 & 0xe0) == 0xe0 and cpuid leaf 1 ecx bits 12,29 "
            "both set (extra block, pr #2474 stage 4b)",
    "C025": "the constant 1, selected by cpuid leaf 7 subleaf 0 ebx "
            "bit 31, gated by (xcr0 & 0xe0) == 0xe0 and cpuid leaf 1 "
            "ecx bits 12,29 both set (extra block, pr #2474 stage 4b)",
}

EXPECTED_FDE_COUNT = 135313

# ------------------------------------------------------- identity reader
# One validated identity reader fronts every entry point below: exact
# ints (never bool/float/str spellings), exact bytes for the pinned
# image (bytearray only in the checked readers), section records with
# only known keys, canonical operand/insn/value spellings, and the
# frozen tables read whole before any census or tracking runs.

_U64 = (1 << 64) - 1
_I64_LO = -(1 << 63)
_SECTION_KEYS = frozenset(("name", "type", "flags", "address",
                           "offset", "size"))
_VALUE_KINDS = frozenset(("PTR", "SLOTADDR", "REFRESHFN",
                          "C0", "C1", "C2", "A"))
_WIDTHS = frozenset((8, 16, 32, 64))
_CANON_REGS = frozenset(
    ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp")
    + tuple(f"r{i}" for i in range(8, 16)))
_MNEMONIC_RE = re.compile(r"[a-z][a-z0-9]*\Z")
_DRIVER_RE = re.compile(r"C[012]([0-9]|[1-5][0-9]|6[0-3])\Z")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")
_STATE_KEY_RE = re.compile(r"stack:(rsp|rbp)[+-]0x[0-9a-f]+\Z")


def _int(value, what, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{what} is not an exact integer in range")
    return value


def _va(value, what="virtual address"):
    return _int(value, what, 0, _U64)


def _data(value, what="data", exact=False):
    if exact:
        if type(value) is not bytes:
            raise ValueError(f"{what} is not exact bytes")
    elif type(value) not in (bytes, bytearray):
        raise ValueError(f"{what} is not bytes or bytearray")
    return value


def _printable(value, what, allow_empty=False):
    if type(value) is not str or (not value and not allow_empty) \
            or any(not 0x20 <= ord(ch) <= 0x7e for ch in value):
        raise ValueError(f"{what} is not printable ASCII text")
    return value


def _path(value, what):
    if isinstance(value, Path):
        value = str(value)
    if type(value) is not str or not value or "\x00" in value:
        raise ValueError(f"{what} is not a path")
    return Path(value)


def _range(value, what="range"):
    if type(value) is not tuple or len(value) != 2:
        raise ValueError(f"{what} is not an exact (lo, hi) pair")
    lo = _va(value[0], f"{what} start")
    hi = _va(value[1], f"{what} end")
    if hi <= lo:
        raise ValueError(f"{what} is empty or reversed")
    return (lo, hi)


def _sections(secs, required=("name", "type", "flags", "address",
                               "offset", "size"), data_len=None):
    if type(secs) is not list or not secs:
        raise ValueError("sections are not a non-empty list")
    seen = set()
    for sec in secs:
        if type(sec) is not dict or not set(required) <= set(sec) \
                or not set(sec) <= _SECTION_KEYS:
            raise ValueError("section record has missing/extra keys")
        _printable(sec["name"], "section name", allow_empty=True)
        if sec["name"] in seen:
            raise ValueError(f"duplicate section {sec['name']!r}")
        seen.add(sec["name"])
        if "type" in sec:
            _int(sec["type"], "section type", 0, (1 << 32) - 1)
        if "flags" in sec:
            _int(sec["flags"], "section flags", 0, _U64)
        for key in ("address", "offset", "size"):
            if key in sec:
                _int(sec[key], f"section {key}", 0, _U64)
        if "address" in sec and "size" in sec \
                and sec["address"] + sec["size"] > _U64 + 1:
            raise ValueError("section address span wraps past u64")
        if data_len is not None and "offset" in sec \
                and "size" in sec and sec.get("type") != 8 \
                and sec["offset"] + sec["size"] > data_len:
            raise ValueError("section lies outside the image")
    return secs


def _named_section(secs, name, required=("name", "offset", "size"),
                   data_len=None):
    _sections(secs, required=required, data_len=data_len)
    matches = [sec for sec in secs if sec["name"] == name]
    if len(matches) != 1:
        raise ValueError(f"expected exactly one {name} section")
    return matches[0]


def _value(value, what="tracked value"):
    if type(value) is not tuple or len(value) != 4:
        raise ValueError(f"{what} is not an exact value tuple")
    kind, off, shift, mask = value
    if kind not in _VALUE_KINDS:
        raise ValueError(f"{what} kind is not a tracked kind")
    _int(off, f"{what} offset", _I64_LO, _U64)
    _int(shift, f"{what} shift", -128, 128)
    _int(mask, f"{what} mask", 0, _U64)
    if kind in ("PTR", "SLOTADDR", "REFRESHFN"):
        if shift != 0 or mask != _U64:
            raise ValueError(f"{what} pointer identity is not exact")
        if kind != "PTR" and off != 0:
            raise ValueError(f"{what} slot identity is not exact")
    elif off != 0:
        raise ValueError(f"{what} word identity is not exact")
    return value


def _state(state, what="tracker state"):
    if type(state) is not dict:
        raise ValueError(f"{what} is not a dict")
    for key, values in state.items():
        if key not in _CANON_REGS and not (
                type(key) is str and _STATE_KEY_RE.match(key)):
            raise ValueError(f"{what} key is not a register/stack cell")
        if type(values) not in (set, frozenset):
            raise ValueError(f"{what} values are not a set")
        for value in values:
            _value(value)
    return state


def _insns(insns, fde=None, what="instructions"):
    if type(insns) is not list or not insns:
        raise ValueError(f"{what} are not a non-empty list")
    previous = None
    for insn in insns:
        if type(insn) is not Insn:
            raise ValueError(f"{what} hold a non-Insn record")
        _va(insn.va, "instruction address")
        _data(insn.data, "instruction bytes", exact=True)
        if not 1 <= len(insn.data) <= 15 or insn.end > _U64 + 1:
            raise ValueError("instruction bytes are not 1..15 exact")
        _printable(insn.text, "instruction text")
        if not _MNEMONIC_RE.match(insn.mnemonic):
            raise ValueError("instruction mnemonic is not canonical")
        if previous is not None and insn.va < previous:
            raise ValueError("instructions overlap or are unordered")
        previous = insn.end
        if fde is not None and not fde[0] <= insn.va < insn.end <= fde[1]:
            raise ValueError("instruction escapes its FDE")
    if fde is not None and insns[0].va != fde[0]:
        raise ValueError("instructions do not decode from the FDE start")
    return insns


def _validate_tables():
    if type(SHA256) is not str or not _DIGEST_RE.match(SHA256):
        raise ValueError("pinned digest is not canonical")
    _int(SIZE, "pinned size", 1, _U64)
    _int(EXPECTED_FDE_COUNT, "expected FDE count", 1, _U64)
    for value, what in ((SLOT_PTR, "cache slot"),
                        (SLOT_REFRESH, "refresh slot"),
                        (CACHE_BASE, "cache base")):
        _va(value, what)
    if SLOT_REFRESH != SLOT_PTR + 8 or len({SLOT_PTR, SLOT_REFRESH,
                                            CACHE_BASE}) != 3:
        raise ValueError("slot/cache identities are not distinct")
    if WORD_VAS != (CACHE_BASE, CACHE_BASE + 8, CACHE_BASE + 16) \
            or WORD_NAMES != ("C0", "C1", "C2"):
        raise ValueError("cache word identities are not exact")
    for value, what in ((HELPER, "helper range"),
                        (SELECTOR, "selector range"),
                        (XCR0_LEAF, "xcr0 leaf range")):
        _range(value, what)
    if type(DRIVERS) is not dict or not DRIVERS:
        raise ValueError("driver table is not a non-empty dict")
    for key, text in DRIVERS.items():
        if type(key) is not str or not _DRIVER_RE.match(key):
            raise ValueError("driver key is not a canonical word bit")
        _printable(text, "driver text")
    if set(REG64) != set(WIDTH) or not REG64:
        raise ValueError("register/width tables do not agree")
    for alias, canon in REG64.items():
        if canon not in _CANON_REGS or WIDTH[alias] not in _WIDTHS:
            raise ValueError("register table entry is not exact")
    for regs, what in ((ARG_REGS, "argument registers"),
                       (CALLER_SAVED, "caller-saved registers")):
        if type(regs) is not tuple or len(set(regs)) != len(regs) \
                or any(reg not in _CANON_REGS for reg in regs):
            raise ValueError(f"{what} are not exact")
    if FULL64 != _U64:
        raise ValueError("full mask identity is not exact")
    for value in (PTR_VALUE, SLOTADDR_VALUE, REFRESHFN_VALUE):
        _value(value)


def _json_value(value, seen=()):
    if value is None or type(value) is bool:
        return value
    if type(value) is int:
        return _int(value, "JSON integer", _I64_LO, _U64)
    if type(value) is str:
        return _printable(value, "JSON string", allow_empty=True)
    if type(value) in (list, dict):
        if id(value) in seen:
            raise ValueError("JSON value is cyclic")
        seen = seen + (id(value),)
        if type(value) is list:
            return [_json_value(item, seen) for item in value]
        out = {}
        for key, item in value.items():
            _printable(key, "JSON key")
            out[key] = _json_value(item, seen)
        return out
    raise ValueError("value is not an exact JSON value")


def _render_json(value):
    return json.dumps(_json_value(value), indent=2) + "\n"


def _write_atomic(path, text):
    if type(text) is not str or "\x00" in text:
        raise ValueError("output text is not exact")
    raw = text.encode("utf-8")
    fd, temporary = tempfile.mkstemp(dir=str(path.parent),
                                      prefix=path.name + ".")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def hx(value):
    return f"0x{_va(value):x}"


# ---------------------------------------------------------------- ELF



def sections(data):
    _data(data, "image")
    if data[:6] != b"\x7fELF\x02\x01" or len(data) < 64 \
            or data[6] != 1:
        raise ValueError("Expected ELF64 little-endian input")
    shoff = struct.unpack_from("<Q", data, 40)[0]
    entsize, count, names_index = struct.unpack_from("<HHH", data, 58)
    if shoff and (count == 0 or names_index == 0xffff):
        if entsize < 64 or shoff + entsize > len(data):
            raise ValueError('Invalid or unsupported ELF section table')
        _, _, _, _, _, _sh0_size, _sh0_link, _, _, _ = struct.unpack_from('<IIQQQQIIQQ', data, shoff)
        if count == 0:
            count = _sh0_size
        if names_index == 0xffff:
            names_index = _sh0_link
    if entsize < 64 or not count or names_index >= count \
            or shoff < 64 or shoff + entsize * count > len(data):
        raise ValueError("Invalid or unsupported ELF section table")
    raw = []
    for index in range(count):
        name, typ, flags, addr, off, size = struct.unpack_from(
            "<IIQQQQ", data, shoff + index * entsize)
        if addr + size > _U64 + 1:
            raise ValueError("Section address span wraps past u64")
        if typ != 8 and off + size > len(data):
            raise ValueError("Section outside file")
        raw.append((name, typ, flags, addr, off, size))
    _n, names_type, _f, _a, names_off, names_size = raw[names_index]
    if names_type != 3 or names_off + names_size > len(data):
        raise ValueError("Section name table is not a string table")
    result = []
    for name, typ, flags, addr, off, size in raw:
        if name >= names_size:
            raise ValueError("Section name lies outside the name table")
        end = data.find(b"\x00", names_off + name,
                        names_off + names_size)
        if end < 0:
            raise ValueError("Section name is not NUL-terminated")
        try:
            text = bytes(data[names_off + name:end]).decode("ascii")
        except UnicodeDecodeError:
            raise ValueError("Section name is not ASCII") from None
        result.append({
            "name": text,
            "type": typ, "flags": flags, "address": addr,
            "offset": off, "size": size,
        })
    return _sections(result, data_len=len(data))


def relocations(data, secs):
    _data(data, "image")
    rela = _named_section(secs, ".rela.dyn", data_len=len(data))
    if "type" in rela and rela["type"] != 4:
        raise ValueError(".rela.dyn is not a RELA section")
    if rela["size"] % 24:
        raise ValueError(".rela.dyn size is not a whole RELA row count")
    rows = []
    seen = set()
    for i in range(rela["size"] // 24):
        off, info, add = struct.unpack_from(
            "<QQq", data, rela["offset"] + i * 24)
        if off in seen:
            raise ValueError("duplicate relocation offset")
        seen.add(off)
        rows.append((off, info, add))
    return rows


def readelf_frames(snapshot):
    """FDE ranges and raw readelf -wf lines from the snapshot."""
    snapshot = _path(snapshot, "snapshot")
    if not snapshot.is_file():
        raise ValueError("snapshot is not a file")
    native = subprocess.check_output(
        ["readelf", "--debug-dump=frames", str(snapshot)], text=True)
    native = native.replace(str(snapshot), "<authenticated-node115>")
    ranges = []
    lines = {}
    for line in native.splitlines():
        m = re.match(
            r"^[0-9a-f]+ [0-9a-f]+ [0-9a-f]+ FDE cie=[0-9a-f]+ "
            r"pc=([0-9a-f]+)\.\.([0-9a-f]+)\s*$", line)
        if m:
            lo, hi = int(m.group(1), 16), int(m.group(2), 16)
            if hi <= lo or hi > _U64 + 1:
                raise ValueError("FDE range is empty or wraps past u64")
            if (lo, hi) in lines:
                raise ValueError("duplicate FDE range")
            ranges.append((lo, hi))
            lines[(lo, hi)] = line
        elif " FDE " in line:
            raise ValueError("malformed FDE line in readelf output")
    ranges.sort()
    for first, second in zip(ranges, ranges[1:]):
        if second[0] < first[1]:
            raise ValueError("FDE ranges overlap")
    return ranges, lines

# ---------------------------------------------------------------- census


def rip_census(data, secs):
    """Every candidate RIP-relative site in executable sections.

    A modrm byte with mod=00, rm=101 is followed by a disp32; the
    target is (VA after disp32) + disp32.  The scan is prefix
    agnostic, so it covers legacy, REX, 0F-escape and VEX forms.
    Candidates are validated against objdump later; random byte
    patterns cannot survive that validation.
    """
    _validate_tables()
    _data(data, "image")
    _sections(secs, required=("name", "flags", "address",
                               "offset", "size"),
              data_len=len(data))
    targets = {SLOT_PTR: "slot_ptr", SLOT_REFRESH: "slot_refresh"}
    for va in WORD_VAS:
        targets[va] = f"word_{WORD_NAMES[WORD_VAS.index(va)]}"
    neighbour_lo, neighbour_hi = CACHE_BASE - 0x20, CACHE_BASE + 0x28
    sites = []
    neighbours = []
    for sec in secs:
        if not (sec["flags"] & 0x4) or sec["size"] == 0 \
                or sec.get("type") == 8:
            continue
        blob = data[sec["offset"]:sec["offset"] + sec["size"]]
        base = sec["address"]
        for p in range(len(blob) - 5):
            if blob[p] & 0xC7 == 0x05:
                disp, = struct.unpack_from("<i", blob, p + 1)
                tgt = base + p + 5 + disp
                if tgt in targets:
                    sites.append({"modrm_va": base + p, "target": tgt,
                                  "kind": targets[tgt]})
                elif neighbour_lo <= tgt < neighbour_hi \
                        and tgt not in WORD_VAS:
                    neighbours.append({"modrm_va": base + p, "target": tgt})
    return sites, neighbours


def movabs_census(data, secs):
    _validate_tables()
    _data(data, "image")
    _sections(secs, required=("name", "flags", "address",
                               "offset", "size"),
              data_len=len(data))
    hits = []
    wanted = {SLOT_PTR, SLOT_REFRESH, *WORD_VAS}
    for sec in secs:
        if not (sec["flags"] & 0x4) or sec["size"] == 0 \
                or sec.get("type") == 8:
            continue
        blob = data[sec["offset"]:sec["offset"] + sec["size"]]
        for value in wanted:
            pat = struct.pack("<Q", value)
            i = 0
            while True:
                i = blob.find(pat, i)
                if i < 0:
                    break
                hits.append({"va": sec["address"] + i, "value": value})
                i += 1
    return hits


def direct_call_census(data, secs, callee):
    _data(data, "image")
    _sections(secs, required=("name", "flags", "address",
                               "offset", "size"),
              data_len=len(data))
    _va(callee, "callee")
    sites = []
    for sec in secs:
        if not (sec["flags"] & 0x4) or sec["size"] == 0 \
                or sec.get("type") == 8:
            continue
        blob = data[sec["offset"]:sec["offset"] + sec["size"]]
        base = sec["address"]
        for p in range(len(blob) - 5):
            if blob[p] == 0xE8:
                disp, = struct.unpack_from("<i", blob, p + 1)
                if base + p + 5 + disp == callee:
                    sites.append(base + p)
    return sites


# ---------------------------------------------------------------- disassembly

REG64 = {}
for _base, _aliases in {
    "rax": ("rax", "eax", "ax", "al", "ah"),
    "rbx": ("rbx", "ebx", "bx", "bl", "bh"),
    "rcx": ("rcx", "ecx", "cx", "cl", "ch"),
    "rdx": ("rdx", "edx", "dx", "dl", "dh"),
    "rsi": ("rsi", "esi", "si", "sil"),
    "rdi": ("rdi", "edi", "di", "dil"),
    "rbp": ("rbp", "ebp", "bp", "bpl"),
    "rsp": ("rsp", "esp", "sp", "spl"),
}.items():
    for _alias in _aliases:
        REG64[_alias] = _base
for _i in range(8, 16):
    for _alias, _canon in ((f"r{_i}", f"r{_i}"), (f"r{_i}d", f"r{_i}"),
                           (f"r{_i}w", f"r{_i}"), (f"r{_i}b", f"r{_i}")):
        REG64[_alias] = _canon

WIDTH = {}
for _alias in REG64:
    if _alias.startswith("r") and _alias[1:].isdigit():
        WIDTH[_alias] = 64
    elif _alias.endswith("d") and _alias[:-1][1:].isdigit():
        WIDTH[_alias] = 32
    elif _alias.endswith("w") and _alias[:-1][1:].isdigit():
        WIDTH[_alias] = 16
    elif _alias.endswith("b") and _alias[:-1][1:].isdigit():
        WIDTH[_alias] = 8
for _alias, _w in (("rax", 64), ("eax", 32), ("ax", 16), ("al", 8), ("ah", 8),
                   ("rbx", 64), ("ebx", 32), ("bx", 16), ("bl", 8), ("bh", 8),
                   ("rcx", 64), ("ecx", 32), ("cx", 16), ("cl", 8), ("ch", 8),
                   ("rdx", 64), ("edx", 32), ("dx", 16), ("dl", 8), ("dh", 8),
                   ("rsi", 64), ("esi", 32), ("si", 16), ("sil", 8),
                   ("rdi", 64), ("edi", 32), ("di", 16), ("dil", 8),
                   ("rbp", 64), ("ebp", 32), ("bp", 16), ("bpl", 8),
                   ("rsp", 64), ("esp", 32), ("sp", 16), ("spl", 8)):
    WIDTH[_alias] = _w

ARG_REGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
CALLER_SAVED = ("rax", "rcx", "rdx", "rsi", "rdi",
                "r8", "r9", "r10", "r11")

INSN_LINE = re.compile(r"^\s+([0-9a-f]+):\t([0-9a-f ]*?)\s*\t(.*)$")



class Insn:
    __slots__ = ("va", "data", "text", "mnemonic", "operands", "comment")

    def __init__(self, va, data, text):
        self.va = _va(va, "instruction address")
        _data(data, "instruction bytes", exact=True)
        if not 1 <= len(data) <= 15 or va + len(data) > _U64 + 1:
            raise ValueError("instruction bytes are not 1..15 exact")
        self.data = data
        self.text = _printable(text, "instruction text")
        if text != text.strip() or "\t" in text:
            raise ValueError("instruction text is not canonical")
        parts = text.split(None, 1)
        self.mnemonic = parts[0] if parts else ""
        if not _MNEMONIC_RE.match(self.mnemonic):
            raise ValueError("instruction mnemonic is not canonical")
        rest = parts[1] if len(parts) > 1 else ""
        if "#" in rest:
            ops, _, comment = rest.partition("#")
            self.operands = _strip_strict(ops)
            self.comment = _strip_strict(comment)
            if not self.comment:
                raise ValueError("instruction comment is empty")
        else:
            self.operands = _strip_strict(rest)
            self.comment = ""
        if self.operands:
            split_operands(self.operands)

    @property
    def end(self):
        return self.va + len(self.data)

    def comment_target(self):
        if not self.comment:
            return None
        m = re.match(r"^([0-9a-f]+)(?:\s|$)", self.comment)
        if not m:
            if re.match(r"^[0-9A-Fa-f]+(?:\s|$)", self.comment):
                raise ValueError("comment target is not canonical hex")
            return None
        return _va(int(m.group(1), 16), "comment target")


def disassemble(snapshot, lo, hi):
    """objdump one FDE; returns (export_text, [Insn])."""
    snapshot = _path(snapshot, "snapshot")
    if not snapshot.is_file():
        raise ValueError("snapshot is not a file")
    lo, hi = _range((lo, hi), "FDE range")
    native = subprocess.check_output(
        ["objdump", "-d", "-M", "intel",
         f"--start-address={lo:#x}", f"--stop-address={hi:#x}",
         str(snapshot)], text=True)
    native = native.replace(str(snapshot), "<authenticated-node115>")
    insns = []
    current = None
    for line in native.splitlines():
        m = INSN_LINE.match(line)
        if not m:
            continue
        va = int(m.group(1), 16)
        raw_text = m.group(2).replace(" ", "")
        if raw_text and (len(raw_text) % 2
                         or not re.fullmatch(r"[0-9a-f]+", raw_text)):
            raise ValueError("objdump instruction bytes are not exact")
        raw = bytes.fromhex(raw_text) if raw_text else b""
        body = m.group(3)
        if body == "":
            if current is None or va != current.va or not raw:
                raise ValueError("objdump continuation has no owner")
            current = Insn(current.va, current.data + raw,
                           current.text)
            insns[-1] = current
            continue
        if not raw:
            raise ValueError("objdump instruction has no bytes")
        current = Insn(va, raw, body)
        insns.append(current)
    _insns(insns, (lo, hi))
    return native, insns


def split_operands(text):
    _printable(text, "operands", allow_empty=True)
    if text != text.strip():
        raise ValueError("operands are not canonical")
    if not text:
        return []
    parts = []
    depth = 0
    current = ""
    for ch in text:
        if ch == "[":
            depth += 1
            if depth > 1:
                raise ValueError("operands nest memory brackets")
        elif ch == "]":
            depth -= 1
            if depth < 0:
                raise ValueError("operands have unbalanced brackets")
        if ch == "," and depth == 0:
            parts.append(_strip_strict(current))
            current = ""
        else:
            current += ch
    if depth != 0:
        raise ValueError("operands have unbalanced brackets")
    parts.append(_strip_strict(current))
    if any(not part for part in parts):
        raise ValueError("operands hold an empty operand")
    return parts


def parse_memory(operand):
    """Parse 'QWORD PTR [base+index*scale+disp]' style operands."""
    _printable(operand, "memory operand")
    m = re.match(r"^(?:(BYTE|WORD|DWORD|QWORD|XMMWORD) PTR )?\[([^]]*)\]$",
                 operand)
    if not m:
        if operand.startswith("[") or re.match(
                r"(BYTE|WORD|DWORD|QWORD|XMMWORD) PTR ", operand):
            raise ValueError("memory operand is not canonical")
        return None
    size = {"BYTE": 8, "WORD": 16, "DWORD": 32, "QWORD": 64,
            "XMMWORD": 128, None: 64}[m.group(1)]
    inside = m.group(2)
    if not inside or " " in inside:
        raise ValueError("memory operand is not canonical")
    base = None
    index = None
    disp = None
    terms = re.findall(r"[+-]?[^+-]+", inside)
    if "".join(terms) != inside:
        raise ValueError("memory operand is not canonical")
    for term in terms:
        sign = -1 if term.startswith("-") else 1
        body = term.lstrip("+-")
        if not body:
            raise ValueError("memory operand holds an empty term")
        if body in REG64:
            if sign < 0:
                raise ValueError("memory register term is negated")
            if base is None:
                base = REG64[body]
            elif index is None:
                index = REG64[body]
            else:
                raise ValueError("memory operand has a third register")
        elif "*" in body:
            reg, _, scale = body.partition("*")
            if sign < 0 or reg not in REG64 \
                    or scale not in ("1", "2", "4", "8") \
                    or index is not None:
                raise ValueError("memory index term is not exact")
            index = REG64[reg]
        elif body == "rip":
            if sign < 0 or base is not None:
                raise ValueError("memory rip term is not exact")
            base = "rip"
        elif re.fullmatch(r"0x[0-9a-f]+", body):
            if disp is not None:
                raise ValueError("memory operand has two displacements")
            disp = sign * int(body, 16)
        elif re.fullmatch(r"[0-9]+", body):
            if disp is not None:
                raise ValueError("memory operand has two displacements")
            disp = sign * int(body)
        else:
            raise ValueError("memory operand term is not exact")
    if base == "rip" and index is not None:
        raise ValueError("memory rip operand holds an index")
    if index == "rsp":
        raise ValueError("memory index cannot be rsp")
    if disp is None:
        disp = 0
    if base is None and index is None:
        # Absolute form objdump prints as [0x<va>]: the printed value is
        # the full VA (sign-extended disp32 / moffs), not a raw disp.
        _int(disp, "memory displacement", _I64_LO, _U64)
    else:
        # x86-64 base/index displacements are disp8/disp32, sign-extended;
        # anything outside i32 cannot be encoded in the instruction.
        # objdump prints a negative rip displacement as its 64-bit two's
        # complement ([rip+0xffffffffff01b690]); check the value it encodes.
        encoded = disp
        if base == "rip" and 1 << 63 <= disp < 1 << 64:
            encoded = disp - (1 << 64)
        _int(encoded, "memory displacement", -(1 << 31), (1 << 31) - 1)
    return {"size": size, "base": base, "index": index, "disp": disp}


def parse_operand(operand):
    _printable(operand, "operand")
    if operand != operand.strip():
        raise ValueError("operand is not canonical")
    if operand in REG64:
        return ("reg", REG64[operand], WIDTH[operand], operand)
    mem = parse_memory(operand)
    if mem is not None:
        return ("mem", mem)
    if re.fullmatch(r"-?0x[0-9a-f]+", operand):
        value = int(operand, 16)
        return ("imm", _int(value, "immediate", _I64_LO, _U64))
    if re.fullmatch(r"-?[0-9]+", operand):
        return ("imm", _int(int(operand), "immediate",
                            _I64_LO, _U64))
    m = re.match(r"^([0-9a-f]+)\s*<", operand)
    if m:
        return ("addr", _va(int(m.group(1), 16), "operand address"))
    return ("other", operand)

# ---------------------------------------------------------------- value tracking
#
# A tracked value is a tuple (kind, off, shift, mask):
#   kind: "PTR" | "SLOTADDR" | "REFRESHFN" | "W0" | "W1" | "W2" | "A"
#   off:  for PTR, the byte offset added to the cache base
#   shift: for words/A, net right shift applied since the load
#   mask: for words/A, the set of original bits that may still be
#         nonzero, as a Python int bitmask over original bit numbers
# "A" is the refresh helper's raw return (publication: raw return =
# A, and C0 bit i = A bit i for i < 63; C0 bit 63 is the constant H).
#
# Tracking is a may-analysis over the body's control-flow graph:
# each register and stack cell maps to a SET of possible tracked
# values, joined at block entries, so a use is recorded only when a
# real control path can carry the value to it.  Untracked is the
# empty set.  Events are deduplicated per (site, kind, word, bits).

FULL64 = (1 << 64) - 1
PTR_VALUE = ("PTR", 0, 0, FULL64)
SLOTADDR_VALUE = ("SLOTADDR", 0, 0, FULL64)
REFRESHFN_VALUE = ("REFRESHFN", 0, 0, FULL64)



def word_value(name, cap):
    if type(name) is not str or name not in ("C0", "C1", "C2", "A"):
        raise ValueError("word name is not exact")
    if cap is not None and (type(cap) is not int or cap not in _WIDTHS):
        raise ValueError("word cap is not an exact width")
    mask = FULL64 if cap is None else (1 << cap) - 1
    return (name, 0, 0, mask)


def mapped_bits(value, imm, width):
    """Original bit positions selected by an immediate mask applied
    to the value in its current (shifted, width-capped) state."""
    _value(value)
    _int(imm, "mask immediate", _I64_LO, _U64)
    if type(width) is not int or width not in _WIDTHS:
        raise ValueError("mask width is not an exact width")
    _kind, _off, shift, mask = value
    imm &= (1 << width) - 1
    bits = []
    for b in range(width):
        if imm >> b & 1:
            original = b + shift
            if 0 <= original < 64 and (mask >> original) & 1:
                bits.append(original)
    return bits

def build_blocks(insns, fde):
    """Split the body into basic blocks; returns (blocks, edges).

    blocks: list of lists of Insn.  edges: dict block index ->
    set of successor block indices (fallthrough + direct targets
    inside the FDE).  Calls do not split blocks.
    """
    fde = _range(fde, "FDE range")
    _insns(insns, fde)
    index = {insn.va: i for i, insn in enumerate(insns)}
    leaders = {insns[0].va}
    for i, insn in enumerate(insns):
        if insn.mnemonic.startswith("j") or insn.mnemonic == "ret":
            ops = split_operands(insn.operands) if insn.operands else []
            if ops:
                target = parse_operand(ops[0])
                if target[0] == "addr" and fde[0] <= target[1] < fde[1]:
                    leaders.add(target[1])
            if i + 1 < len(insns):
                leaders.add(insns[i + 1].va)
    blocks = []
    current = []
    for insn in insns:
        if insn.va in leaders and current:
            blocks.append(current)
            current = []
        current.append(insn)
    if current:
        blocks.append(current)
    block_of = {}
    for bi, block in enumerate(blocks):
        for insn in block:
            block_of[insn.va] = bi
    edges = {bi: set() for bi in range(len(blocks))}
    for bi, block in enumerate(blocks):
        last = block[-1]
        fall = bi + 1 if bi + 1 < len(blocks) else None
        if last.mnemonic == "ret":
            continue
        if last.mnemonic == "jmp":
            ops = split_operands(last.operands) if last.operands else []
            target = parse_operand(ops[0]) if ops else ("other", None)
            if target[0] == "addr" and target[1] in block_of:
                edges[bi].add(block_of[target[1]])
            continue
        if last.mnemonic.startswith("j"):
            if fall is not None:
                edges[bi].add(fall)
            ops = split_operands(last.operands) if last.operands else []
            target = parse_operand(ops[0]) if ops else ("other", None)
            if target[0] == "addr" and target[1] in block_of:
                edges[bi].add(block_of[target[1]])
            continue
        if fall is not None:
            edges[bi].add(fall)
    return blocks, edges


class Tracker:
    def __init__(self, fde):
        self.fde = _range(fde, "FDE range")
        self.events = []
        self.loads = []
        self.slot_sites = []
        self.refresh_sites = []
        self._seen_events = set()

    def note(self, site, kind, value, **kw):
        if type(kind) is not str or not re.fullmatch(
                r"[a-z][a-z0-9_]*", kind):
            raise ValueError("event kind is not canonical")
        if value is not None:
            _value(value)
        _json_value(kw)
        if "bits" in kw and (type(kw["bits"]) is not list or any(
                type(bit) is not int or not 0 <= bit < 64
                for bit in kw["bits"])):
            raise ValueError("event bits are not exact")
        event = {"site": hx(site), "kind": kind,
                 "word": value[0] if value else None}
        event.update(kw)
        key = json.dumps(event, sort_keys=True)
        if key not in self._seen_events:
            self._seen_events.add(key)
            self.events.append(event)

    # state: dict name -> frozenset of values; registers and
    # "stack:<key>" cells share the map.
    @staticmethod
    def join(a, b):
        _state(a)
        _state(b)
        out = {key: frozenset(values) for key, values in a.items()}
        for key, values in b.items():
            merged = out.get(key, frozenset()) | values
            out[key] = merged if len(merged) <= 4 else frozenset()
        return out

    def run_block(self, block, state, record):
        if type(block) is not list:
            raise ValueError("block is not a list")
        if block:
            _insns(block, what="block instructions")
        _state(state)
        if type(record) is not bool:
            raise ValueError("record flag is not exact bool")
        values = {k: set(v) for k, v in state.items()}
        pushed = []
        defined_here = set()

        def get(name):
            return values.get(name, set())

        def setv(name, new_values):
            values[name] = set(new_values)
            if new_values:
                defined_here.add(name)
            else:
                defined_here.discard(name)

        def kill(name):
            values[name] = set()

        pending = []  # (value, width, kind, site) from test/cmp

        def flush_pending(mnemonic):
            nonlocal pending
            if mnemonic in ("mov", "movabs", "movzx", "movsxd", "movsx",
                            "lea", "nop", "push", "pop"):
                return  # flags survive these; keep the pending test
            current, pending = pending, []
            if not record:
                return
            for value, width, kind, site in current:
                if mnemonic in ("je", "jne"):
                    if kind == "test_self":
                        self.note(site, "zero_check", value, jcc=mnemonic)
                    elif kind == "cmp_imm":
                        self.note(site, "compare", value, jcc=mnemonic)
                elif mnemonic in ("js", "jns") and kind == "test_self":
                    bit = width - 1 + value[2]
                    if 0 <= bit < 64 and (value[3] >> bit) & 1:
                        self.note(site, "sign_test", value, bits=[bit],
                                  jcc=mnemonic)
                    else:
                        self.note(site, "sign_test_constant", value,
                                  jcc=mnemonic)
                elif (mnemonic.startswith("j") and mnemonic != "jmp") \
                        or mnemonic.startswith("set") \
                        or mnemonic.startswith("cmov"):
                    self.note(site, "flags_use", value, jcc=mnemonic)

        for insn in block:
            mn = insn.mnemonic
            ops = split_operands(insn.operands) if insn.operands else []
            parsed = [parse_operand(o) for o in ops]
            flush_pending(mn)

            if mn in ("mov", "movabs") and len(parsed) == 2:
                dst, src = parsed
                if dst[0] == "reg":
                    dreg = dst[1]
                    if src[0] == "reg":
                        setv(dreg, get(src[1]))
                    elif src[0] == "imm":
                        kill(dreg)
                    elif src[0] == "mem":
                        mem = src[1]
                        if mem["base"] == "rip":
                            tgt = insn.comment_target()
                            if tgt == SLOT_PTR:
                                setv(dreg, {PTR_VALUE})
                                if record:
                                    self.slot_sites.append(insn.va)
                            elif tgt == SLOT_REFRESH:
                                setv(dreg, {REFRESHFN_VALUE})
                            elif tgt in WORD_VAS:
                                name = WORD_NAMES[WORD_VAS.index(tgt)]
                                cap = None if mem["size"] >= 64 \
                                    else mem["size"]
                                setv(dreg, {word_value(name, cap)})
                                if record:
                                    self.loads.append(
                                        {"site": hx(insn.va), "word": name,
                                         "width": mem["size"]})
                            else:
                                kill(dreg)
                        else:
                            base_values = get(mem["base"]) \
                                if mem["base"] else set()
                            new_values = set()
                            handled = False
                            for bv in base_values:
                                if bv[0] == "PTR":
                                    handled = True
                                    eff = bv[1] + mem["disp"]
                                    if eff in (0, 8, 16):
                                        name = WORD_NAMES[eff // 8]
                                        cap = None if mem["size"] >= 64 \
                                            else mem["size"]
                                        new_values.add(word_value(name, cap))
                                        if record:
                                            self.loads.append(
                                                {"site": hx(insn.va),
                                                 "word": name,
                                                 "width": mem["size"]})
                                    elif record:
                                        self.note(insn.va,
                                                  "outside_triple_load", bv,
                                                  offset=eff)
                                elif bv[0] == "SLOTADDR":
                                    handled = True
                                    if mem["disp"] == 0:
                                        new_values.add(PTR_VALUE)
                                    elif mem["disp"] == 8:
                                        new_values.add(REFRESHFN_VALUE)
                            if not handled and mem["base"] in ("rsp", "rbp") \
                                    and mem["index"] is None:
                                key = f"stack:{mem['base']}{mem['disp']:+#x}"
                                new_values = set(get(key))
                            setv(dreg, new_values)
                    else:
                        kill(dreg)
                elif dst[0] == "mem":
                    mem = dst[1]
                    src_values = get(src[1]) if src[0] == "reg" else set()
                    if mem["base"] == "rip":
                        if record:
                            for value in src_values:
                                if value[0] != "PTR":
                                    self.note(insn.va, "store_forward",
                                              value,
                                              dest=hx(insn.comment_target()
                                                      or 0))
                    elif mem["base"] in ("rsp", "rbp") \
                            and mem["index"] is None:
                        key = f"stack:{mem['base']}{mem['disp']:+#x}"
                        setv(key, src_values)
                    else:
                        base_values = get(mem["base"]) \
                            if mem["base"] else set()
                        is_cache = False
                        for bv in base_values:
                            if bv[0] == "PTR":
                                is_cache = True
                                if record:
                                    self.note(insn.va, "cache_write", bv,
                                              offset=bv[1] + mem["disp"])
                        if record and not is_cache:
                            for value in src_values:
                                if value[0] != "PTR":
                                    self.note(insn.va, "store_forward",
                                              value,
                                              dest="register-indirect")
                continue

            if mn in ("movzx", "movsxd", "movsx") and len(parsed) == 2:
                dst, src = parsed
                if dst[0] == "reg":
                    if src[0] == "reg":
                        new_values = set()
                        for value in get(src[1]):
                            if value[0] in ("W0", "W1", "W2", "A"):
                                mask = 0
                                for b in range(src[2]):
                                    original = b + value[2]
                                    if 0 <= original < 64 \
                                            and (value[3] >> original) & 1:
                                        mask |= 1 << original
                                new_values.add((value[0], 0, value[2], mask))
                            else:
                                new_values.add(value)
                        setv(dst[1], new_values)
                    elif src[0] == "mem":
                        mem = src[1]
                        new_values = set()
                        for bv in (get(mem["base"]) if mem["base"]
                                   else set()):
                            if bv[0] == "PTR":
                                eff = bv[1] + mem["disp"]
                                if eff in (0, 8, 16):
                                    name = WORD_NAMES[eff // 8]
                                    new_values.add(
                                        word_value(name, mem["size"]))
                                    if record:
                                        self.loads.append(
                                            {"site": hx(insn.va),
                                             "word": name,
                                             "width": mem["size"]})
                        setv(dst[1], new_values)
                    else:
                        kill(dst[1])
                continue

            if mn == "lea" and len(parsed) == 2:
                dst, src = parsed
                if dst[0] == "reg":
                    if src[0] == "mem" and src[1]["base"] == "rip" \
                            and insn.comment_target() == SLOT_PTR:
                        setv(dst[1], {SLOTADDR_VALUE})
                        if record:
                            self.slot_sites.append(insn.va)
                    elif src[0] == "mem":
                        mem = src[1]
                        new_values = set()
                        for bv in (get(mem["base"]) if mem["base"]
                                   else set()):
                            if bv[0] == "PTR" and mem["index"] is None:
                                new_values.add(("PTR", bv[1] + mem["disp"],
                                                0, FULL64))
                        setv(dst[1], new_values)
                    else:
                        kill(dst[1])
                continue

            if mn == "test" and len(parsed) == 2:
                a, b = parsed
                if a[0] == "reg":
                    for value in get(a[1]):
                        if value[0] in ("PTR", "SLOTADDR", "REFRESHFN"):
                            continue
                        if b[0] == "reg" and b[1] == a[1]:
                            pending.append((value, a[2], "test_self",
                                            insn.va))
                        elif b[0] == "imm":
                            bits = mapped_bits(value, b[1], a[2])
                            if record:
                                self.note(insn.va, "mask_test", value,
                                          bits=bits)
                            pending.append((value, a[2], "mask_test",
                                            insn.va))
                        elif record:
                            self.note(insn.va, "other_use", value,
                                      detail="test")
                continue

            if mn == "cmp" and len(parsed) == 2:
                a, b = parsed
                if a[0] == "reg":
                    for value in get(a[1]):
                        if value[0] in ("PTR", "SLOTADDR", "REFRESHFN"):
                            continue
                        if b[0] == "imm" and b[1] == 0:
                            pending.append((value, a[2], "test_self",
                                            insn.va))
                        elif b[0] == "imm":
                            if record:
                                self.note(insn.va, "compare", value,
                                          imm=f"0x{b[1]:x}")
                            pending.append((value, a[2], "cmp_imm",
                                            insn.va))
                        elif record:
                            self.note(insn.va, "other_use", value,
                                      detail="cmp")
                continue

            if mn == "bt" and len(parsed) == 2:
                a, b = parsed
                if a[0] == "reg" and record:
                    for value in get(a[1]):
                        if value[0] in ("PTR", "SLOTADDR", "REFRESHFN"):
                            continue
                        if b[0] == "imm":
                            _int(b[1], "bt immediate", 0, 255)
                            bit = b[1] + value[2]
                            if 0 <= bit < 64 and (value[3] >> bit) & 1:
                                self.note(insn.va, "bt_test", value,
                                          bits=[bit])
                            else:
                                self.note(insn.va, "bt_test_constant",
                                          value)
                        else:
                            self.note(insn.va, "bt_test_dynamic", value)
                continue

            if mn == "and" and len(parsed) == 2:
                dst, src = parsed
                if dst[0] == "reg":
                    current = get(dst[1])
                    if src[0] == "imm" and current:
                        new_values = set()
                        for value in current:
                            if value[0] in ("PTR", "SLOTADDR", "REFRESHFN"):
                                new_values.add(value)
                                continue
                            bits = mapped_bits(value, src[1], dst[2])
                            if record:
                                new_values_jcc = False
                                if len(bits) == 1:
                                    self.note(insn.va, "bit_extract",
                                              value, bits=bits, via="and")
                                else:
                                    self.note(insn.va, "mask_use", value,
                                              bits=bits)
                            mask = 0
                            for bit in bits:
                                mask |= 1 << bit
                            new_values.add((value[0], 0, value[2], mask))
                        setv(dst[1], new_values)
                    else:
                        if record:
                            for value in current:
                                if value[0] not in ("PTR", "SLOTADDR",
                                                   "REFRESHFN"):
                                    self.note(insn.va, "other_use", value,
                                              detail="and")
                        kill(dst[1])
                continue

            if mn in ("shr", "shl", "sar") and len(parsed) == 2:
                dst, src = parsed
                if dst[0] == "reg":
                    current = get(dst[1])
                    if src[0] == "imm" and current:
                        _int(src[1], "shift immediate", 0, 255)
                        new_values = set()
                        for value in current:
                            if value[0] in ("PTR", "SLOTADDR", "REFRESHFN"):
                                new_values.add(value)
                                continue
                            if record:
                                self.note(insn.va, "shift_use", value,
                                          direction=mn, count=src[1])
                            shift = value[2] + src[1] if mn != "shl" \
                                else value[2] - src[1]
                            new_values.add((value[0], 0, shift, value[3]))
                        setv(dst[1], new_values)
                    else:
                        if record:
                            for value in current:
                                if value[0] not in ("PTR", "SLOTADDR",
                                                   "REFRESHFN"):
                                    self.note(insn.va, "other_use", value,
                                              detail=mn)
                        kill(dst[1])
                continue

            if mn in ("or", "xor", "add", "sub", "imul", "inc", "dec",
                      "neg", "not", "rol", "ror", "sal", "shld", "shrd"):
                if mn == "xor" and len(parsed) == 2 \
                        and parsed[0][0] == "reg" \
                        and parsed[1][0] == "reg" \
                        and parsed[0][1] == parsed[1][1]:
                    kill(parsed[0][1])
                    continue
                if record:
                    seen = set()
                    for p in parsed:
                        if p[0] == "reg":
                            for value in get(p[1]):
                                if value[0] in ("PTR", "SLOTADDR",
                                                "REFRESHFN"):
                                    continue
                                if (p[1], value) not in seen:
                                    seen.add((p[1], value))
                                    self.note(insn.va, "other_use", value,
                                              detail=mn)
                if parsed and parsed[0][0] == "reg":
                    kill(parsed[0][1])
                continue

            if mn == "xchg" and len(parsed) == 2:
                a, b = parsed
                if a[0] == "reg" and b[0] == "reg":
                    va_, vb_ = get(a[1]), get(b[1])
                    setv(a[1], vb_)
                    setv(b[1], va_)
                continue

            if mn.startswith("cmov") and len(parsed) == 2:
                dst, src = parsed
                if dst[0] == "reg":
                    if src[0] == "reg" and get(src[1]):
                        if record:
                            for value in get(src[1]):
                                if value[0] not in ("PTR", "SLOTADDR",
                                                    "REFRESHFN"):
                                    self.note(insn.va, "cmov_merge", value,
                                              detail=mn)
                        setv(dst[1], get(dst[1]) | get(src[1]))
                continue

            if mn == "push" and len(parsed) == 1:
                if parsed[0][0] == "reg":
                    pushed.append((parsed[0][1], set(get(parsed[0][1]))))
                continue

            if mn == "pop" and len(parsed) == 1:
                if parsed[0][0] == "reg":
                    reg = parsed[0][1]
                    restored = set()
                    for i in range(len(pushed) - 1, -1, -1):
                        if pushed[i][0] == reg:
                            restored = pushed.pop(i)[1]
                            break
                    setv(reg, restored)
                continue

            if mn == "call" and len(parsed) == 1:
                operand = parsed[0]
                target = None
                if operand[0] == "mem" and operand[1]["base"] == "rip":
                    target = insn.comment_target()
                elif operand[0] == "addr":
                    target = operand[1]
                is_refresh = target == SLOT_REFRESH or (
                    operand[0] == "reg"
                    and any(v[0] == "REFRESHFN" for v in get(operand[1])))
                if record and not is_refresh:
                    for reg in ARG_REGS:
                        for value in get(reg):
                            if reg in defined_here:
                                if value[0] == "PTR":
                                    self.note(insn.va, "ptr_forward",
                                              value,
                                              dest=hx(target) if target
                                              else "indirect")
                                else:
                                    self.note(insn.va, "call_forward",
                                              value,
                                              dest=hx(target) if target
                                              else "indirect")
                            else:
                                self.note(insn.va, "call_live_in", value,
                                          reg=reg,
                                          dest=hx(target) if target
                                          else "indirect")
                if record and operand[0] == "reg":
                    for value in get(operand[1]):
                        if value[0] not in ("PTR", "SLOTADDR", "REFRESHFN"):
                            self.note(insn.va, "call_forward", value,
                                      detail="call target is the tracked "
                                             "word")
                if is_refresh and record:
                    self.refresh_sites.append(insn.va)
                    self.note(insn.va, "refresh_call", None)
                for reg in CALLER_SAVED:
                    kill(reg)
                if is_refresh:
                    setv("rax", {word_value("A", None)})
                continue

            if mn == "jmp" and len(parsed) == 1:
                operand = parsed[0]
                if operand[0] == "reg":
                    reg_values = get(operand[1])
                    if any(v[0] == "REFRESHFN" for v in reg_values):
                        if record:
                            self.refresh_sites.append(insn.va)
                            self.note(insn.va, "refresh_call", None,
                                      via="tail")
                    elif record:
                        for value in reg_values:
                            if value[0] not in ("PTR", "SLOTADDR",
                                                "REFRESHFN"):
                                self.note(insn.va, "other_use", value,
                                          detail="jump target is the "
                                                 "tracked word")
                continue

            if mn == "ret":
                if record:
                    for value in get("rax"):
                        if value[0] not in ("PTR", "SLOTADDR", "REFRESHFN"):
                            self.note(insn.va, "return_forward", value)
                continue

            # generic fallback
            if parsed and parsed[0][0] == "reg":
                kill(parsed[0][1])
            if record:
                for p in parsed[1:]:
                    if p[0] == "reg":
                        for value in get(p[1]):
                            if value[0] not in ("PTR", "SLOTADDR",
                                                "REFRESHFN"):
                                self.note(insn.va, "other_use", value,
                                          detail=mn)
        return {k: frozenset(v) for k, v in values.items()}


def track_fde(insns, fde):
    """CFG may-analysis over one body.  Returns the record dict."""
    _validate_tables()
    fde = _range(fde, "FDE range")
    blocks, edges = build_blocks(insns, fde)
    tracker = Tracker(fde)
    entry = [dict() for _ in blocks]
    # fixpoint over block entry states (no event recording)
    changed = True
    rounds = 0
    while changed and rounds < 64:
        changed = False
        rounds += 1
        for bi, block in enumerate(blocks):
            state = entry[bi]
            tracker_pass = Tracker(fde)
            exit_state = tracker_pass.run_block(block, state, record=False)
            for succ in edges[bi]:
                merged = Tracker.join(entry[succ], exit_state)
                if merged != entry[succ]:
                    entry[succ] = merged
                    changed = True
    # recording pass with the converged entry states
    for bi, block in enumerate(blocks):
        tracker.run_block(block, entry[bi], record=True)

    bits_tested = {}
    for event in tracker.events:
        if event["kind"] in ("mask_test", "bt_test", "sign_test",
                             "bit_extract") and event.get("bits"):
            bits_tested.setdefault(event["word"], set()).update(
                event["bits"])
    # canonical order: may-analysis value sets iterate in
    # hash-dependent order, so events and loads are sorted by site
    # to keep regeneration byte-identical across processes.
    events = sorted(
        tracker.events,
        key=lambda e: (int(e["site"], 16), e["kind"], e["word"] or "",
                       json.dumps(e, sort_keys=True)))
    loads = sorted(tracker.loads,
                   key=lambda load: (int(load["site"], 16), load["word"]))
    record = {
        "range": f"{hx(fde[0])}..{hx(fde[1])}",
        "bytes": fde[1] - fde[0],
        "cfg_blocks": len(blocks),
        "slot_load_sites": [hx(s) for s in sorted(set(tracker.slot_sites))],
        "refresh_call_sites": [hx(s)
                               for s in sorted(set(tracker.refresh_sites))],
        "loads": loads,
        "words_read": sorted({load["word"] for load in tracker.loads}),
        "events": events,
        "bits_tested": {k: sorted(v) for k, v in sorted(bits_tested.items())},
    }
    return record


# ---------------------------------------------------------------- analysis



def body_sha256(data, secs, lo, hi):
    _data(data, "image")
    lo, hi = _range((lo, hi), "body range")
    text = _named_section(secs, ".text",
                          required=("name", "address", "offset",
                                    "size"),
                          data_len=len(data))
    if "type" in text and text["type"] == 8:
        raise ValueError(".text is not file-backed")
    if not text["address"] <= lo < hi <= text["address"] + text["size"]:
        raise ValueError("body range lies outside .text")
    off = text["offset"] + (lo - text["address"])
    body = bytes(data[off:off + (hi - lo)])
    if len(body) != hi - lo:
        raise ValueError("body lies outside the image")
    return hashlib.sha256(body).hexdigest()

def analyse(data):
    _validate_tables()
    _data(data, "image", exact=True)
    survey = os.environ.get("CRB_SURVEY")
    if survey not in (None, "", "1"):
        raise ValueError("CRB_SURVEY is not an exact survey flag")
    secs = sections(data)
    rel = relocations(data, secs)
    slots_for_cache = sorted(o for o, _i, a in rel if a == CACHE_BASE)
    slots_for_helper = sorted(o for o, _i, a in rel if a == HELPER[0])
    slots_for_c1c2 = sorted(o for o, _i, a in rel
                            if a in (CACHE_BASE + 8, CACHE_BASE + 16))
    if slots_for_cache != [SLOT_PTR]:
        raise ValueError(f"cache slot census changed: {slots_for_cache}")
    if slots_for_helper != [SLOT_REFRESH]:
        raise ValueError(f"refresh slot census changed: {slots_for_helper}")
    if slots_for_c1c2:
        raise ValueError(f"unexpected slots at C1/C2: {slots_for_c1c2}")

    sites, neighbours = rip_census(data, secs)
    movabs = movabs_census(data, secs)
    direct_helper_calls = direct_call_census(data, secs, HELPER[0])
    direct_selector_calls = direct_call_census(data, secs, SELECTOR[0])

    with tempfile.TemporaryDirectory(dir=ROOT) as directory:
        snapshot = Path(directory) / "node115.elf"
        snapshot.write_bytes(data)
        ranges, frame_lines = readelf_frames(snapshot)
        if len(ranges) != EXPECTED_FDE_COUNT:
            raise ValueError(
                f"FDE count {len(ranges)} != {EXPECTED_FDE_COUNT}")
        starts = [r[0] for r in ranges]

        import bisect

        def owner(va):
            i = bisect.bisect_right(starts, va) - 1
            if i >= 0 and ranges[i][0] <= va < ranges[i][1]:
                return ranges[i]
            return None

        # validate every candidate site against decoded instructions
        owner_sites = {}
        rejected = []
        fde_insns = {}
        fde_exports = {}
        for site in sites:
            fde = owner(site["modrm_va"])
            if fde is None:
                rejected.append({**site, "reason": "no owning FDE"})
                continue
            if fde not in fde_insns:
                export, insns = disassemble(snapshot, fde[0], fde[1])
                fde_insns[fde] = insns
                fde_exports[fde] = export
            insns = fde_insns[fde]
            match = None
            for insn in insns:
                if insn.va <= site["modrm_va"] < insn.end:
                    off = site["modrm_va"] - insn.va
                    disp_bytes = insn.data[off + 1:off + 5]
                    if len(disp_bytes) == 4:
                        disp, = struct.unpack("<i", disp_bytes)
                        if insn.end + disp == site["target"] \
                                and insn.comment_target() == site["target"]:
                            match = insn
                    break
            if match is None:
                rejected.append({**site, "reason":
                                 "no decoded instruction with this target"})
                continue
            owner_sites.setdefault(fde, []).append(
                {**site, "insn_va": match.va})

        records_by_fde = {}
        for fde in sorted(owner_sites):
            record = track_fde(fde_insns[fde], fde)
            record["sha256"] = body_sha256(data, secs, fde[0], fde[1])
            if fde == HELPER:
                record["role"] = "publisher"
            elif fde == SELECTOR:
                record["role"] = "selector"
            else:
                record["role"] = "consumer"
            record["validated_sites"] = [
                {"insn": hx(s["insn_va"]), "kind": s["kind"]}
                for s in sorted(owner_sites[fde],
                                key=lambda s: s["insn_va"])]
            records_by_fde[fde] = record

    publisher = records_by_fde.get(HELPER)
    selector = records_by_fde.get(SELECTOR)
    consumers = [records_by_fde[f] for f in sorted(records_by_fde)
                 if records_by_fde[f]["role"] == "consumer"]

    # driver coverage: every tested bit must have a pinned driver
    used_drivers = {}
    for record in records_by_fde.values():
        for word, bits in record["bits_tested"].items():
            for bit in bits:
                key = f"{word}{bit}"
                if word == "A":
                    if bit >= 63:
                        raise ValueError("A bit 63 tested but A has no "
                                         "bit 63 driver (C0 bit 63 is H)")
                    key = f"C0{bit}"
                if key not in DRIVERS:
                    if survey == "1":
                        used_drivers[key] = "SURVEY-MISSING"
                        continue
                    raise ValueError(f"no pinned driver for tested {key}")
                used_drivers[key] = DRIVERS[key]

    def bit_testers(word):
        out = {}
        for record in records_by_fde.values():
            if record["role"] == "publisher":
                continue
            bits = record["bits_tested"].get(word, [])
            if word == "A":
                bits = []
            for bit in bits:
                out.setdefault(bit, []).append(record["range"])
        return {str(b): v for b, v in sorted(out.items())}

    summary = {
        "owner_fdes": len(records_by_fde),
        "consumers": len(consumers),
        "slot_reference_instructions": sum(
            len(r["validated_sites"]) for r in records_by_fde.values()),
        "word_readers": {
            name: [r["range"] for r in records_by_fde.values()
                   if name in r["words_read"] and r["role"] != "publisher"]
            for name in ("C0", "C1", "C2")
        },
        "a_return_testers": [r["range"] for r in records_by_fde.values()
                             if "A" in r["bits_tested"]
                             and r["role"] != "publisher"],
        "bits_tested": {name: bit_testers(name)
                        for name in ("C0", "C1", "C2")},
    }

    census = {
        "fde_count": len(ranges),
        "rip_sites_by_kind": {},
        "validated_sites": sum(len(v) for v in owner_sites.values()),
        "candidate_sites": len(sites),
        "rejected_candidates": [
            {"modrm": hx(r["modrm_va"]), "target": hx(r["target"]),
             "kind": r["kind"], "reason": r["reason"]} for r in rejected],
        "movabs_hits": [{"va": hx(h["va"]), "value": hx(h["value"])}
                        for h in movabs],
        "direct_calls_to_refresh_helper": [hx(s)
                                           for s in direct_helper_calls],
        "direct_calls_to_selector": [hx(s) for s in direct_selector_calls],
        "neighbour_references": [
            {"modrm": hx(n["modrm_va"]), "target": hx(n["target"])}
            for n in neighbours],
    }
    for site in sites:
        census["rip_sites_by_kind"][site["kind"]] = \
            census["rip_sites_by_kind"].get(site["kind"], 0) + 1

    records = {
        "target_sha256": hashlib.sha256(data).hexdigest(),
        "target_size": len(data),
        "slots": {
            "cache_ptr_slot": hx(SLOT_PTR),
            "cache_ptr_addend": hx(CACHE_BASE),
            "refresh_slot": hx(SLOT_REFRESH),
            "refresh_addend": hx(HELPER[0]),
            "slots_with_cache_addend": [hx(s) for s in slots_for_cache],
            "slots_pointing_at_C1_C2": [hx(s) for s in slots_for_c1c2],
        },
        "census": census,
        "publisher": publisher,
        "selector": selector,
        "consumers": consumers,
        "drivers": used_drivers,
        "summary": summary,
        "captured_code_executed": False,
    }

    frames_text = "".join(
        frame_lines[fde] + "\n" for fde in sorted(records_by_fde)
        if fde in frame_lines)
    exports = []
    first = True
    for fde in sorted(records_by_fde):
        export = fde_exports[fde]
        lines = export.splitlines(keepends=True)
        if not first:
            # drop the repeated objdump preamble (everything up to and
            # including the "Disassembly of section" line)
            cut = 0
            for i, line in enumerate(lines):
                if line.startswith("Disassembly of section"):
                    cut = i + 1
                    break
            lines = lines[cut:]
        exports.append("".join(lines))
        first = False
    return records, frames_text, "".join(exports)



def authenticate(data):
    _validate_tables()
    _data(data, "image", exact=True)
    if len(data) != SIZE or hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError("input is not the pinned node #115 capture")


def generate(binary, output):
    binary = _path(binary, "binary")
    output = _path(output, "output")
    if not binary.is_file():
        raise ValueError("binary is not a file")
    if output.exists() and not output.is_dir():
        raise ValueError("output is not a directory")
    data = binary.read_bytes()
    authenticate(data)
    records, frames_text, exports_text = analyse(data)
    rendered = (("records.json", _render_json(records)),
                ("frames.txt", frames_text),
                ("consumers.objdump.txt", exports_text))
    for _name, text in rendered:
        if type(text) is not str or "\x00" in text:
            raise ValueError("packet text is not exact")
        text.encode("utf-8")
    output.mkdir(parents=True, exist_ok=True)
    for name, text in rendered:
        _write_atomic(output / name, text)
    return records


def main(argv=None):
    if argv is not None:
        if type(argv) not in (list, tuple) or any(
                type(arg) is not str or "\x00" in arg for arg in argv):
            raise ValueError("argv is not exact text")
        argv = list(argv)
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=TARGET)
    parser.add_argument("--output", type=Path,
                        default=ROOT / "work/cache-readback-check")
    args = parser.parse_args(argv)
    records = generate(args.binary, args.output)
    summary = records["summary"]
    print(f"owners={summary['owner_fdes']} "
          f"consumers={summary['consumers']} "
          f"sites={summary['slot_reference_instructions']}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
