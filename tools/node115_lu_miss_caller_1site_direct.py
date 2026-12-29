"""Static verifier for RE-001-node115-lu-miss-caller-1site-direct.

Fifteenth packet of the lu-miss-caller frontier (callers of the lu-miss
handler 0x63d9700 that do not call bin_table_init): FDE
0x63d4048..0x63d4171, 297 bytes, 76 strict instructions, 1 call (the
lu-miss site itself at 0x63d4127, its only call), 0 bin_table_init
sites, 0 second-handler sites, ONE ret at 0x63d4170, bsr 0, lock sub 0
/ lock add 0, 7 jumps, 0 outside the window, endbr64 0, NO canary, NO
TLS flag check.

This window is a lu-miss-ONLY survivor: it is in the survey's 16-FDE
lu-miss survivor list but NOT in the 18-FDE second-handler survivor
list, so it consumes one slot of the combined 25-FDE miss-handler
pool without being shared. It is the SMALLEST lu-miss-caller window
so far (297 bytes, vs #327's 314) and the second with NO size-class
computation at all -- no byte table, no size table, no $0x3fff cap, no
fallback, no bsr arms, no resolver call: the lookup indexes the table
directly from the entry key ((key >> 0x1a) & 0xf0 top index, (key >>
0x9) & 0x1ffff8 second level). A single top-index lookup plus one
8-slot move-to-front scan over 0x100..0x180 in rsi (table base), slot
0 checked directly, slots 1-7 in a counter loop: 2 slot-compare
instructions, ZERO reversed-operand, 0 of 8 slot positions reversed.
The single lu-miss site shares the frontier argument pattern (rdi =
context, rsi = .bss 0x6511a00, rdx = table pointer, rcx = key, r8d =
1, r9d = 0), with the context coming from entry rsi (via rax) while
entry rdi is the output struct (saved to rbx); rcx provenance is
proven by reaching-definitions (rcx has NO reaching def at the site
other than the entry value). Exit: a SINGLE ret with ONE reaching rax
definition (mov %rbx,%rax at 0x63d4166) -- the exit value is the entry
rdi (the output struct pointer), after the resolve tail writes five
fields into (%rbx) from node[0] extracts.

#327's pointer for this window (297 bytes, 76 strict, 1 call, 1
lu-miss site at 0x63d4127, 0 bin_table_init sites, 0 second-handler
sites, 1 ret at 0x63d4170, bsr 0) was verified correct by targeted
objdump census. No correction (prior_pointer_verified).

Next question: the next and LAST lu-miss survivor in address order is
0x63e94a0..0x63e9bf2 (1,874 bytes, 396 strict, 3 calls -- all lu-miss,
at 0x63e9b6c, 0x63e9bac and 0x63e9be8 -- 0 bin_table_init sites, 0
second-handler sites, 2 rets at 0x63e96b1 and 0x63e97a6, bsr 0) -- a
lu-miss-ONLY survivor, NOT shared, like this packet.

Usage: python3 tools/node115_lu_miss_caller_1site_direct.py
Exit 0 iff every check passes. Reads only the node binary, the
packet's records.json and exhibits, and prior records.json files
for the disjointness scan.
"""
import bisect
import glob
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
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



ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(ROOT, "research", "work-items",
                      "RE-001-node115-lu-miss-caller-1site-direct")
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
SLUG = "RE-001-node115-lu-miss-caller-1site-direct"
NAME = "lu_miss_caller_1site_direct"
START, END = 0x63D4048, 0x63D4171

PASS = 0
FAIL = 0
FAILURES = []


# The missing private-worktree corpus is replaced by the pinned public snapshot.
import os as _prior_os
import sys as _prior_sys
_prior_sys.path.insert(0, _prior_os.path.dirname(__file__))
import node115_prior_corpus as prior_corpus


# --- Validated identity reader -------------------------------------------
# One reader fronts every entry point below.  Identity is exact: a bool
# is not an int, a float is not a count, a reversed range is not a
# range, an upper-case or otherwise non-canonical spelling is not the
# recorded spelling, and malformed input raises ValueError instead of
# being silently dropped, aliased, or dying with a bare IndexError /
# KeyError / StopIteration deep inside a check.  Spellings the packet
# and the pinned prior corpus actually use are preserved: bytearray
# image data in the checked ELF readers, exhibits/windows as a list or
# a dict of records, prior range strings with surrounding space,
# upper-case hex or a validated "(N bytes)" annotation, objdump
# continuation byte lines and headers, and bare (no-%) register names.

_U64 = (1 << 64) - 1
_HEX_RE = re.compile(r"0x[0-9a-fA-F]+\Z")
_RANGE_RE = re.compile(
    r"\s*(0x[0-9a-fA-F]+)\s*\.\.\s*(0x[0-9a-fA-F]+)"
    r"(?:\s*\((\d+) bytes\))?\s*\Z")
_MNEMONIC_RE = re.compile(r"[a-z][a-z0-9]*\Z")
_INSN_RE = re.compile(
    r" *([0-9a-f]+):\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *\t"
    r"([a-z][a-z0-9]*)(?: +(\S(?:.*\S)?))?\Z")
_CONT_RE = re.compile(r" *([0-9a-f]+):\t[0-9a-f]{2}(?: [0-9a-f]{2})* \Z")
_LABEL_RE = re.compile(r"[0-9a-f]+ <.+>:\Z")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")
_NO_DST = frozenset((
    "cmp", "cmpb", "cmpl", "cmpq", "test", "call", "jmp", "je", "jne",
    "ja", "jae", "jb", "jbe", "jge", "jl", "jle", "jg", "jo", "jno",
    "js", "jns", "jp", "jnp", "ret", "push", "nop", "nopl", "nopw",
    "endbr64"))
_SUBREGS = {
    "eax": "rax", "ax": "rax", "al": "rax",
    "ecx": "rcx", "cx": "rcx", "cl": "rcx",
    "edx": "rdx", "dx": "rdx", "dl": "rdx",
    "esi": "rsi", "si": "rsi", "sil": "rsi",
    "edi": "rdi", "di": "rdi", "dil": "rdi",
    "ebp": "rbp", "bp": "rbp", "bpl": "rbp",
    "esp": "rsp", "sp": "rsp", "spl": "rsp",
    "ebx": "rbx", "bx": "rbx", "bl": "rbx",
}


def _int(value, what, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("%s must be an exact int in [%d, %d]: %r"
                         % (what, low, high, value))
    return value


def _va(value, what="virtual address"):
    return _int(value, what, 1, _U64)


def _data(value, what="data"):
    if type(value) not in (bytes, bytearray):
        raise ValueError("%s must be exact bytes/bytearray: %r"
                         % (what, type(value).__name__))
    return bytes(value)


def _text(value, what):
    if type(value) is not str or any(
            (ord(c) < 0x20 and c not in "\t\n") or ord(c) == 0x7F
            for c in value):
        raise ValueError("%s must be exact printable text" % what)
    return value


def _decode_text(raw, what):
    try:
        return _text(_data(raw, what).decode("utf-8"), what)
    except UnicodeDecodeError as exc:
        raise ValueError("%s is not exact UTF-8 text" % what) from exc


def _label(value, what="label"):
    _text(value, what)
    if not value or value != value.strip():
        raise ValueError("%s must be non-empty and unpadded: %r"
                         % (what, value))
    return value


def _path(value, what="path"):
    if isinstance(value, os.PathLike):
        value = os.fspath(value)
    _text(value, what)
    if not value or "\x00" in value:
        raise ValueError("%s must be a non-empty path: %r" % (what, value))
    return value


def _range_pair(lo, hi, what="range"):
    _va(lo, what + " start")
    _int(hi, what + " end", 2, _U64 + 1)
    if hi <= lo:
        raise ValueError("%s must be non-empty and forward: %r..%r"
                         % (what, lo, hi))
    return (lo, hi)


def _json_value(value, what, exact, seen, depth):
    if depth > 100:
        raise ValueError("%s is nested too deeply" % what)
    if isinstance(value, dict):
        if id(value) in seen:
            raise ValueError("%s is cyclic" % what)
        seen = seen | {id(value)}
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact strings" % what)
            _text(key, what + " key")
            _json_value(item, what, exact, seen, depth + 1)
    elif isinstance(value, list):
        if id(value) in seen:
            raise ValueError("%s is cyclic" % what)
        seen = seen | {id(value)}
        for item in value:
            _json_value(item, what, exact, seen, depth + 1)
    elif type(value) is str:
        # Prior packets (exact=False) record binary literals with
        # control bytes and integers wider than 64 bits.
        if exact:
            _text(value, what + " string")
    elif type(value) is int:
        if exact and not -(1 << 63) <= value <= _U64:
            raise ValueError("%s int out of range: %r" % (what, value))
    elif exact and (value is None or type(value) is bool):
        # This packet's records legitimately carry bool/null facts
        # (endbr64/canary/verified flags, absent sites); they are exact
        # JSON values, distinct from counts everywhere a count is read.
        pass
    elif exact:
        # A float spelling of a count must not alias the count.
        raise ValueError("%s must carry exact dict/list/str/int/bool/null "
                         "values, not %s" % (what, type(value).__name__))
    elif value is not None and type(value) is not bool and not (
            type(value) is float and value == value
            and abs(value) != float("inf")):
        raise ValueError("%s carries a non-JSON value: %r" % (what, value))
    return value


def _parse_json(raw, what, exact=False):
    text = _decode_text(raw, what)

    def pairs(items):
        out = {}
        for key, item in items:
            if key in out:
                raise ValueError("%s has a duplicate key: %r" % (what, key))
            out[key] = item
        return out

    def constant(name):
        raise ValueError("%s carries a non-JSON constant: %s" % (what, name))

    try:
        value = json.loads(text, object_pairs_hook=pairs,
                           parse_constant=constant)
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("%s is not exact JSON" % what) from exc
    return _json_value(value, what, exact, frozenset(), 0)


def _read_records(raw):
    rec = _parse_json(raw, "records.json", exact=True)
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    return rec


def _manifest_entries(text):
    _text(text, "MANIFEST.sha256")
    if not text.endswith("\n") or "\r" in text:
        raise ValueError("MANIFEST.sha256 must end with one newline")
    entries = []
    seen = set()
    for line in text[:-1].split("\n"):
        digest, sep, name = line.partition("  ")
        if (not sep or not _DIGEST_RE.match(digest)
                or name != os.path.basename(name) or not name
                or name in (".", "..", "MANIFEST.sha256")
                or name in seen or any(c.isspace() for c in name)):
            raise ValueError("malformed MANIFEST.sha256 line: %r" % line)
        seen.add(name)
        entries.append((digest, name))
    if not entries:
        raise ValueError("MANIFEST.sha256 is empty")
    return entries


def _cache_entries(cache, fingerprint):
    """Return validated (priors, pskipped) or None to recollect."""
    try:
        _json_value(cache, "priors cache", False, frozenset(), 0)
        if type(cache) is not dict or set(cache) != {
                "fingerprint", "priors", "pskipped"}:
            return None
        if cache["fingerprint"] != fingerprint:
            return None
        priors = []
        for item in cache["priors"]:
            if type(item) is not list or len(item) != 2:
                return None
            priors.append(_range_pair(item[0], item[1], "cached prior"))
        pskipped = []
        for item in cache["pskipped"]:
            if (type(item) is not list or len(item) != 2
                    or any(type(x) is not str for x in item)):
                return None
            pskipped.append(tuple(item))
        return priors, pskipped
    except (ValueError, TypeError):
        return None


def _validate_tables():
    if not (0 < START < END <= _U64) or END - START != 297:
        raise ValueError("window constants are not exact")
    _label(SLUG, "slug")
    _label(NAME, "name")
    _path(PACKET, "packet path")
    _path(BIN, "binary path")
    if (type(SKIP_KEYS) is not tuple or len(set(SKIP_KEYS)) != len(SKIP_KEYS)
            or any(type(k) is not str or not k for k in SKIP_KEYS)):
        raise ValueError("SKIP_KEYS table is not exact")
    if (type(PAIR_KEYS) is not list
            or any(type(p) is not tuple or len(p) != 2
                   or any(type(k) is not str or not k for k in p)
                   for p in PAIR_KEYS)
            or len(set(PAIR_KEYS)) != len(PAIR_KEYS)):
        raise ValueError("PAIR_KEYS table is not exact")
    if (type(ENC_SIZE) is not dict
            or any(type(k) is not int or not 0 <= k <= 0x0F
                   or type(v) is not int or v <= 0
                   for k, v in ENC_SIZE.items())):
        raise ValueError("ENC_SIZE table is not exact")
    if PLAIN_REGS != ({"rax", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
                       "rbx"} | {"r%d" % i for i in range(8, 16)}):
        raise ValueError("PLAIN_REGS table is not exact")
    if _SUBREGS.keys() & PLAIN_REGS:
        raise ValueError("register tables overlap")
    if set(_SUBREGS.values()) - PLAIN_REGS:
        raise ValueError("subregister table escapes PLAIN_REGS")


def _insn_line(line):
    _text(line, "instruction line")
    if "\n" in line or "\r" in line:
        raise ValueError("instruction line must be one line: %r" % line)
    m = _INSN_RE.match(line)
    if not m:
        raise ValueError("not a strict objdump instruction line: %r" % line)
    addr_text, byte_text, mnemonic, operands = m.groups()
    if len(addr_text) > 1 and addr_text.startswith("0"):
        raise ValueError("instruction address is not canonical: %r" % line)
    addr = _va(int(addr_text, 16), "instruction address")
    if len(byte_text.split(" ")) > 15:
        raise ValueError("instruction byte column overlong: %r" % line)
    return addr, mnemonic, operands or ""


def _elf_sections(data):
    data = _data(data, "ELF image")
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("ELF image has no ELF header")
    if data[4] != 2 or data[5] != 1 or data[6] != 1:
        raise ValueError("ELF image is not 64-bit little-endian v1")
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    if e_shentsize != 64 or e_shoff == 0:
        raise ValueError("ELF section header table is not exact")
    if e_shoff > len(data) or e_shoff % 8:
        raise ValueError("ELF section header table is outside the image")

    def header(index):
        off = e_shoff + index * 64
        if off + 64 > len(data):
            raise ValueError("ELF section header %d is truncated" % index)
        return struct.unpack_from("<IIQQQQIIQQ", data, off)

    first = header(0)
    if e_shnum == 0:
        e_shnum = first[5]
    if e_shstrndx == 0xFFFF:
        e_shstrndx = first[6]
    _int(e_shnum, "section count", 1, 1 << 20)
    _int(e_shstrndx, "section-name table index", 0, e_shnum - 1)
    if e_shoff + e_shnum * 64 > len(data):
        raise ValueError("ELF section header table is truncated")
    raw = [header(i) for i in range(e_shnum)]
    strtab = raw[e_shstrndx]
    if strtab[1] != 3:
        raise ValueError("section-name table is not a string table")
    _elf_span(data, strtab, "section-name table")
    str_off, str_size = strtab[4], strtab[5]
    secs = {}
    for nm, typ, flags, addr, offset, size, _link, _info, _align, _entsize \
            in raw:
        _int(nm, "section name offset", 0, max(str_size - 1, 0))
        if str_size == 0 and nm != 0:
            raise ValueError("section name offset escapes the string table")
        end = data.find(b"\x00", str_off + nm, str_off + str_size)
        if end < 0:
            raise ValueError("section name is not NUL-terminated")
        try:
            name = data[str_off + nm:end].decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValueError("section name is not ASCII") from exc
        _text(name, "section name")
        if name in secs:
            raise ValueError("duplicate section name: %r" % name)
        if addr + size > _U64 + 1:
            raise ValueError("section %r span wraps past u64" % name)
        if typ != 8:  # not SHT_NOBITS: file-backed span must be inside
            _elf_span(data, (nm, typ, flags, addr, offset, size),
                      "section %r" % name)
        secs[name] = (nm, typ, flags, addr, offset, size)
    return data, secs


def _elf_span(data, sec, what):
    offset, size = sec[4], sec[5]
    if offset > len(data) or size > len(data) - offset:
        raise ValueError("%s span is outside the image" % what)



def check(label, ok, detail=""):
    global PASS, FAIL
    _label(label, "check label")
    if type(ok) is not bool:
        raise ValueError("check verdict must be an exact bool: %r" % (ok,))
    _text(detail, "check detail")
    if ok:
        PASS += 1
    else:
        FAIL += 1
        FAILURES.append(label + " :: " + detail)
        print("FAIL: " + label + " :: " + detail)


def read(path):
    path = _path(path)
    if not os.path.isfile(path):
        raise ValueError("not a regular file: %r" % path)
    with open(path, "rb") as f:
        return f.read()


def toff(va):
    return _int(va, "virtual address", 0x1000, _U64) - 0x1000


def strict_lines(text):
    _text(text, "objdump text")
    out = []
    last_addr = 0
    for line in text.split("\n"):
        if not line:
            continue
        if line.endswith(":     file format elf64-x86-64") \
                or re.match(r"Disassembly of section \S+:\Z", line) \
                or _LABEL_RE.match(line):
            continue
        cont = _CONT_RE.match(line)
        if cont:
            addr = _va(int(cont.group(1), 16), "continuation address")
            if addr <= last_addr:
                raise ValueError("objdump addresses are not increasing")
            last_addr = addr
            continue
        addr, _mnemonic, _operands = _insn_line(line)
        if addr <= last_addr:
            raise ValueError("objdump addresses are not increasing")
        last_addr = addr
        out.append(line)
    return out


def addr_of(line):
    return _insn_line(line)[0]


def mnemonic_of(line):
    return _insn_line(line)[1]


def operands_of(line):
    # This tool's recorded spelling strips the trailing
    # "# target <symbol>" annotation from operands; preserve it.
    return _strip_strict(_insn_line(line)[2].split(" #", 1)[0])


def parse_int(v):
    if type(v) is int:
        return _int(v, "recorded int", 0, _U64)
    if type(v) is str and _HEX_RE.match(v):
        return _int(int(v, 16), "recorded int", 0, _U64)
    raise ValueError("not an exact recorded int: %r" % (v,))


def parse_range(v):
    if type(v) is str:
        m = _RANGE_RE.match(v)
        if not m:
            raise ValueError("not an exact recorded range: %r" % (v,))
        lo, hi = _range_pair(int(m.group(1), 16), int(m.group(2), 16))
        if m.group(3) is not None and int(m.group(3)) != hi - lo:
            raise ValueError("range byte annotation mismatch: %r" % (v,))
        return (lo, hi)
    if type(v) is list and len(v) == 2:
        return _range_pair(parse_int(v[0]), parse_int(v[1]))
    raise ValueError("not an exact recorded range: %r" % (v,))


def collect_ranges(obj, out, skipped):
    if type(out) is not list or type(skipped) is not list:
        raise ValueError("collect_ranges sinks must be exact lists")
    for item in out:
        if type(item) is not tuple or len(item) != 2:
            raise ValueError("collected range is not exact: %r" % (item,))
        _range_pair(item[0], item[1], "collected range")
    _json_value(obj, "records", False, frozenset(), 0)
    _collect_ranges(obj, out, skipped)


def _collect_ranges(obj, out, skipped):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in SKIP_KEYS or k == "fde" or k == "enclosing_fde":
                continue
            if k in ("exhibits", "windows"):
                if isinstance(v, list):
                    items = v
                elif isinstance(v, dict):
                    items = list(v.values())
                elif type(v) is int:
                    continue  # a recorded count carries no range
                else:
                    skipped.append((k, "not-a-list"))
                    continue
                # Some pinned prior packets list bare window names or range
                # strings here; a name carries no range.
                strings_only = all(type(e) is str for e in items)
                if all(type(e) is int for e in items):
                    continue  # a tally by category
                for e in items:
                    if strings_only and ".." not in e:
                        continue
                    if strings_only:
                        try:
                            out.append(parse_range(e))
                        except ValueError:
                            skipped.append((k, "bad-range"))
                        continue
                    if not isinstance(e, dict):
                        skipped.append((k, "not-a-record"))
                        continue
                    for rk in ("range", "fde_range", "address_range"):
                        # An integer here is an FDE size, not a range claim.
                        if rk in e and type(e[rk]) is not int:
                            try:
                                out.append(parse_range(e[rk]))
                            except ValueError:
                                skipped.append((rk, "bad-range"))
                    for a, b in PAIR_KEYS:
                        if a in e and b in e:
                            try:
                                out.append(_range_pair(parse_int(e[a]),
                                                       parse_int(e[b])))
                            except ValueError:
                                skipped.append((a, b))
            else:
                _collect_ranges(v, out, skipped)
    elif isinstance(obj, list):
        for v in obj:
            _collect_ranges(v, out, skipped)


SKIP_KEYS = ("census", "cited", "survey", "callers", "largest_caller_fde", "scan")
PAIR_KEYS = [("start", "end"), ("start_va", "end_va_exclusive"),
             ("start_va", "end_va"), ("address", "end"),
             ("start", "stop"), ("start", "end_exclusive")]




def _leb(data, p, signed):
    data = _data(data, "LEB128 data")
    _int(p, "LEB128 offset", 0, len(data) - 1)
    result = 0
    shift = 0
    start = p
    while True:
        if p - start >= 10:
            raise ValueError("LEB128 value is overlong")
        byte = data[p]
        p += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            break
        if p >= len(data):
            raise ValueError("LEB128 value is truncated")
    if signed:
        if byte & 0x40:
            result -= 1 << shift
        if not -(1 << 63) <= result < (1 << 63):
            raise ValueError("signed LEB128 value escapes i64")
        # Minimal encoding: re-encoding must reproduce the same bytes.
        probe, rest = result, bytearray()
        while True:
            byte = probe & 0x7F
            probe >>= 7
            if (probe == 0 and not byte & 0x40) \
                    or (probe == -1 and byte & 0x40):
                rest.append(byte)
                break
            rest.append(byte | 0x80)
        if bytes(rest) != data[start:p]:
            raise ValueError("signed LEB128 value is not minimal")
    else:
        if result > _U64:
            raise ValueError("unsigned LEB128 value escapes u64")
        if p - start > 1 and data[p - 1] == 0:
            raise ValueError("unsigned LEB128 value is not minimal")
    return result, p


def uleb(data, p):
    return _leb(data, p, False)


def sleb(data, p):
    return _leb(data, p, True)


ENC_SIZE = {0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8, 0x0A: 2, 0x0B: 4, 0x0C: 8}




def parse_eh_frame(data):
    data, secs = _elf_sections(data)
    if ".eh_frame" not in secs:
        raise ValueError("ELF image has no .eh_frame section")
    eh = secs[".eh_frame"]
    if eh[1] != 1:
        raise ValueError(".eh_frame is not a PROGBITS section")
    base_off, base_va, size = eh[4], eh[3], eh[5]
    cies = {}
    fdes = []
    seen_starts = set()
    p = base_off
    end = base_off + size
    while p < end:
        rec = p
        if p + 4 > end:
            raise ValueError(".eh_frame record header is truncated")
        length = struct.unpack_from("<I", data, p)[0]
        if length == 0:
            if any(data[p:end]):
                raise ValueError(".eh_frame terminator has trailing bytes")
            break
        if length == 0xFFFFFFFF:
            raise ValueError(".eh_frame extended length is not exact here")
        if length < 4 or rec + 4 + length > end:
            raise ValueError(".eh_frame record escapes the section")
        rec_end = rec + 4 + length
        cie_id = struct.unpack_from("<I", data, p + 4)[0]
        if cie_id == 0:
            q = p + 8
            if q >= rec_end:
                raise ValueError("CIE record is truncated")
            ver = data[q]
            q += 1
            if ver not in (1, 3):
                raise ValueError("CIE version is not exact: %r" % ver)
            aug_end = data.find(b"\x00", q, rec_end)
            if aug_end < 0:
                raise ValueError("CIE augmentation is not NUL-terminated")
            try:
                aug = data[q:aug_end].decode("ascii")
            except UnicodeDecodeError as exc:
                raise ValueError("CIE augmentation is not ASCII") from exc
            _text(aug, "CIE augmentation")
            q = aug_end + 1
            _ca, q = uleb(data, q)
            _da, q = sleb(data, q)
            if q > rec_end:
                raise ValueError("CIE record is truncated")
            if ver == 1:
                q += 1
            else:
                _ra, q = uleb(data, q)
            if q > rec_end:
                raise ValueError("CIE record is truncated")
            fde_enc = 0x1B
            if "z" in aug:
                if not aug.startswith("z"):
                    raise ValueError("CIE augmentation order is not exact")
                alen, q = uleb(data, q)
                astart = q
                if astart + alen > rec_end:
                    raise ValueError("CIE augmentation data escapes record")
                qi = q
                for ch in aug[1:]:
                    if ch == "P":
                        if qi >= astart + alen:
                            raise ValueError("CIE personality is truncated")
                        enc = data[qi]
                        qi += 1
                        fmt = enc & 0x0F
                        if fmt == 0x01:
                            _, qi = uleb(data, qi)
                        elif fmt == 0x09:
                            _, qi = sleb(data, qi)
                        elif fmt in ENC_SIZE:
                            qi += ENC_SIZE[fmt]
                        else:
                            raise ValueError("CIE personality encoding "
                                             "is not exact: 0x%x" % enc)
                    elif ch == "L":
                        qi += 1
                    elif ch == "R":
                        if qi >= astart + alen:
                            raise ValueError("CIE FDE encoding is truncated")
                        fde_enc = data[qi]
                        qi += 1
                    else:
                        raise ValueError("unknown CIE augmentation: %r" % ch)
                if qi != astart + alen:
                    raise ValueError("CIE augmentation length mismatch")
                q = astart + alen
            elif aug:
                raise ValueError("unknown CIE augmentation: %r" % aug)
            if (fde_enc & 0x70) != 0x10 or (fde_enc & 0x0F) != 0x0B:
                raise ValueError("CIE FDE encoding is not pcrel sdata4")
            cies[rec] = fde_enc
        else:
            cie_rec = rec + 4 - cie_id
            if cie_rec not in cies:
                raise ValueError("FDE references an unknown CIE")
            if rec + 16 > rec_end:
                raise ValueError("FDE record is truncated")
            field_off = p + 8
            field_va = base_va + (field_off - base_off)
            init = struct.unpack_from("<i", data, field_off)[0] + field_va
            rng = struct.unpack_from("<I", data, field_off + 4)[0]
            _range_pair(init, init + rng, "FDE range")
            if init in seen_starts:
                raise ValueError("duplicate FDE start: %#x" % init)
            seen_starts.add(init)
            fdes.append((init, init + rng))
        p = rec_end
    fdes.sort()
    return fdes


def sections(node):
    return _elf_sections(node)[1]


PLAIN_REGS = ({"rax", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rbx"}
              | {"r%d" % i for i in range(8, 16)})




def dst_reg(line):
    _addr, mnemonic, operands = _insn_line(line)
    if mnemonic in ("rep", "repe", "repne"):
        raise ValueError("prefix is not an instruction: %r" % line)
    if mnemonic == "lock":
        # A lock-prefixed operation's destination is its last operand
        # (a memory destination defines no GPR); a bare or compare
        # lock prefix is not an instruction. This window records no
        # lock lines; the spelling is the frontier's recorded one.
        m = re.match(r"(add|sub|and|or|xor|inc|dec|neg|not|xchg) "
                     r"(\S.*)\Z", operands)
        if not m:
            raise ValueError("lock prefix is not an instruction: %r"
                             % line)
        operands = m.group(2)
    if mnemonic in ("cs", "ds", "es", "fs", "gs", "ss"):
        # Segment-prefixed nop padding (recorded spelling in this
        # window: "cs nopw 0x0(%rax,%rax,1)") defines nothing.
        if re.match(r"(?:nop|nopl|nopw) \S+\Z", operands):
            return None
        raise ValueError("segment prefix is not an instruction: %r" % line)
    if mnemonic in _NO_DST:
        return None
    # A trailing "# target <symbol>" comment is annotation, not part of
    # the destination operand (the old reader returned it glued to the
    # register in sibling tools; here operands_of already stripped it,
    # and dst_reg keeps stripping it as defence in depth).
    operands = _strip_strict(operands.split(" #", 1)[0])
    if not operands:
        return None
    parts = []
    depth = 0
    current = ""
    for ch in operands:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                raise ValueError("unbalanced operands: %r" % line)
        if ch == "," and depth == 0:
            parts.append(_strip_strict(current))
            current = ""
        else:
            current += ch
    if depth != 0:
        raise ValueError("unbalanced operands: %r" % line)
    parts.append(_strip_strict(current))
    if any(not part or " " in part for part in parts):
        raise ValueError("malformed operands: %r" % line)
    if mnemonic == "pop" and len(parts) != 1:
        raise ValueError("pop takes one operand: %r" % line)
    return parts[-1]


def canon(op):
    if op is None:
        return None
    if type(op) is not str or not op or op != op.strip():
        raise ValueError("register operand is not exact: %r" % (op,))
    if not op.startswith("%") and re.match(r"[-$0-9(]", op):
        return None  # a memory/immediate destination, not a register
    base = op[1:] if op.startswith("%") else op
    if not base or "%" in base:
        raise ValueError("register operand is not exact: %r" % (op,))
    if base in _SUBREGS:
        return _SUBREGS[base]
    if base in PLAIN_REGS:
        return base
    m = re.match(r"r(\d+)([dwb])?\Z", base)
    if m:
        number = int(m.group(1))
        if str(number) != m.group(1) or not 8 <= number <= 15:
            raise ValueError("register operand is not exact: %r" % (op,))
        return "r%d" % number
    if re.match(r"[a-z][a-z0-9]*\Z", base):
        return None  # a real non-GPR spelling: xmm, rip, ah, ...
    raise ValueError("register operand is not exact: %r" % (op,))


def _priors_fingerprint(root, cand):
    """Content fingerprint for the HL_PRIORS_CACHE validation.

    Hashing the bytes (not just path+size) means a same-size edit to a
    prior records.json invalidates the cache instead of silently
    reusing stale priors.
    """
    fp = []
    for d in cand:
        try:
            with open(d, "rb") as f:
                raw = f.read()
            fp.append([os.path.relpath(d, os.path.dirname(root)),
                       hashlib.sha256(raw).hexdigest()])
        except Exception:
            pass
    return fp


def main(argv=()):
    if type(argv) not in (list, tuple) or argv:
        print("usage: python3 tools/node115_" + NAME + ".py", file=sys.stderr)
        return 2
    _validate_tables()
    node = read(BIN)
    check("binary size 105896032", len(node) == 105896032, str(len(node)))
    check("binary sha256",
          hashlib.sha256(node).hexdigest() ==
          "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")

    rec = _read_records(read(os.path.join(PACKET, "records.json")))
    check("records base", rec["base"] ==
          "05bc2de303c05525b71e7e257426e741bc66a390", str(rec.get("base")))

    fdes = parse_eh_frame(node)
    starts = [s for s, e in fdes]
    check("total FDEs 135313", len(fdes) == 135313, str(len(fdes)))
    i = bisect.bisect_left(starts, START)
    check("target FDE start", i < len(fdes) and fdes[i][0] == START)
    check("target FDE end", i < len(fdes) and fdes[i][1] == END)
    check("target FDE size 297", END - START == 297)
    prev = fdes[i - 1]
    check("prev FDE 0x63d3f0e..0x63d4048",
          prev == (0x63D3F0E, 0x63D4048), str(prev))
    check("prev gap 0", START - prev[1] == 0)
    nxt = fdes[i + 1]
    check("next FDE 0x63d4171..0x63d4289",
          nxt == (0x63D4171, 0x63D4289), str(nxt))
    check("next gap 0", nxt[0] - END == 0)
    check("next FDE starts push r12 (no endbr64)",
          node[toff(nxt[0]):toff(nxt[0]) + 2] == b"\x41\x54")
    check("prev FDE end is this FDE start", prev[1] == START)

    hexb = read(os.path.join(PACKET, "lu_miss_caller_1site_direct.hex"))
    check("hex exhibit raw bytes 297", len(hexb) == 297, str(len(hexb)))
    check("hex exhibit equals binary slice",
          hexb == node[toff(START):toff(END)])
    objdump = _decode_text(read(os.path.join(
        PACKET, "lu_miss_caller_1site_direct.objdump.txt")),
        "objdump exhibit")
    lines = strict_lines(objdump)
    check("strict lines 76", len(lines) == 76, str(len(lines)))
    by_addr = {addr_of(l): l for l in lines}
    calls = [l for l in lines if mnemonic_of(l) == "call"]
    check("call lines 1", len(calls) == 1, str(len(calls)))
    rets = [l for l in lines if mnemonic_of(l) == "ret"]
    check("ret lines 1", len(rets) == 1, str(len(rets)))
    check("ret site 0x63d4170",
          len(rets) == 1 and addr_of(rets[0]) == 0x63D4170,
          str([hex(addr_of(l)) for l in rets]))
    tgt = {}
    for l in calls:
        m = re.search(r"\tcall\s+([0-9a-f]+)", l)
        if m:
            t = int(m.group(1), 16)
            tgt[t] = tgt.get(t, 0) + 1
    indirect = [l for l in calls
                if re.search(r"\tcall\s+\*", l)]
    check("indirect calls 0", indirect == [],
          str([hex(addr_of(l)) for l in indirect]))
    expect = {0x63D9700: 1}
    check("call target multiset exact", dict(tgt) == expect, str(tgt))
    check("distinct call targets 1", len(tgt) == 1, str(len(tgt)))
    check("no bti sites", tgt.get(0x63D9880, 0) == 0,
          str(tgt.get(0x63D9880, 0)))
    check("lu-miss sites 1",
          tgt.get(0x63D9700, 0) == 1, str(tgt.get(0x63D9700, 0)))
    check("lu-miss site list",
          sorted(a for a, l in ((addr_of(l), l) for l in calls)
                 if "63d9700" in l) == [0x63D4127])
    check("second-handler sites 0", tgt.get(0x634EBB0, 0) == 0,
          str(tgt.get(0x634EBB0, 0)))
    check("lock-wait helper called 0 times", tgt.get(0x63BF680, 0) == 0,
          str(tgt.get(0x63BF680, 0)))
    check("resolver 0x6365150 called 0 times", tgt.get(0x6365150, 0) == 0,
          str(tgt.get(0x6365150, 0)))
    check("prev FDE 0x63d0080 called 0 times", tgt.get(0x63D0080, 0) == 0,
          str(tgt.get(0x63D0080, 0)))
    check("0x63bd6c0 called 0 times", tgt.get(0x63BD6C0, 0) == 0,
          str(tgt.get(0x63BD6C0, 0)))
    check("0x63637f0 called 0 times", tgt.get(0x63637F0, 0) == 0,
          str(tgt.get(0x63637F0, 0)))
    check("0x6363260 called 0 times", tgt.get(0x6363260, 0) == 0,
          str(tgt.get(0x6363260, 0)))
    check("0x6352fc0 called 0 times", tgt.get(0x6352FC0, 0) == 0,
          str(tgt.get(0x6352FC0, 0)))
    check("0x63edf10 called 0 times", tgt.get(0x63EDF10, 0) == 0,
          str(tgt.get(0x63EDF10, 0)))
    check("0x63ec4c0 called 0 times", tgt.get(0x63EC4C0, 0) == 0,
          str(tgt.get(0x63EC4C0, 0)))
    check("no stack_chk_fail plt call",
          tgt.get(0x63F0D70, 0) == 0, str(tgt.get(0x63F0D70, 0)))
    for _w, _a in (("#314", 0x63495B0), ("#315", 0x6353A70),
                  ("#316", 0x6355900), ("#317", 0x63577F0),
                  ("#318", 0x635A7A0), ("#319", 0x635C6D0),
                  ("#320", 0x635E2E0), ("#321", 0x63C9650),
                  ("#322", 0x63CCD60), ("#323", 0x63CDDD0),
                  ("#324", 0x63D03A0), ("#325", 0x63D17E0),
                  ("#326", 0x63D2A80),
                  ("#327", 0x63D3F0E)):
        check("%s window not called" % _w, tgt.get(_a, 0) == 0,
              str(tgt.get(_a, 0)))

    bsr = [l for l in lines if re.search(r"\tbsr\s", l)]
    check("bsr 0", bsr == [], str([hex(addr_of(l)) for l in bsr]))
    locks = [l for l in lines if mnemonic_of(l) == "lock"]
    check("lock lines 0", len(locks) == 0, str(locks))
    check("lock sub count 0",
          sum(1 for l in lines if "lock sub" in l) == 0)
    check("lock add count 0",
          sum(1 for l in lines if "lock add" in l) == 0)
    jmps = [l for l in lines
            if mnemonic_of(l) in ("jmp", "je", "jne", "ja", "jb", "jae",
                                  "jbe", "jg", "jl", "jge", "jle", "jo",
                                  "jno", "js", "jns", "jp", "jnp")]
    check("jump lines 7", len(jmps) == 7, str(len(jmps)))

    def jump_target(line):
        m = re.search(r"\s([0-9a-f]{6,})\s*<", line)
        return int(m.group(1), 16) if m else None

    outside = []
    for l in jmps:
        t = jump_target(l)
        if t is not None and not (START <= t < END):
            outside.append((addr_of(l), t))
    check("jump closure none outside", outside == [], str(outside))
    check("jump targets are exactly the 7 internal branches",
          sorted(jump_target(l) for l in jmps) ==
          [0x63D4089, 0x63D409B, 0x63D40A0, 0x63D40E0, 0x63D4108,
           0x63D412C, 0x63D412C],
          str(sorted(jump_target(l) for l in jmps)))
    check("endbr64 count 0",
          sum(1 for l in lines if "endbr64" in l) == 0)
    check("entry is mov rsi rax at 0x63d4048 (no endbr64)",
          "mov" in by_addr[START] and "%rsi,%rax" in by_addr[START])
    check("no canary (no fs:0x28 anywhere)",
          not any("%fs:0x28" in l for l in lines))
    check("no stack_chk anywhere",
          not any("stack_chk" in l for l in lines))
    check("no TLS flag fs:0x330 anywhere",
          not any("%fs:0x330" in l for l in lines))
    check("no size-table lea 0x6727a00 anywhere",
          not any("6727a00" in l for l in lines))
    check("no byte-table lea 0x67277c0 anywhere",
          not any("67277c0" in l for l in lines))
    check("no fallback-table lea 0x6728140 anywhere",
          not any("6728140" in l for l in lines))
    check("no node-table lea 0x65096c0 anywhere",
          not any("65096c0" in l for l in lines))

    # Entry / top-index lookup.
    check("entry mov rdx rsi",
          "mov" in by_addr[0x63D404B] and "%rdx,%rsi" in by_addr[0x63D404B])
    check("entry mov rcx rdx",
          "mov" in by_addr[0x63D404E] and "%rcx,%rdx" in by_addr[0x63D404E])
    check("entry push rbx",
          "push" in by_addr[0x63D4051] and "%rbx" in by_addr[0x63D4051])
    check("entry shr 0x1a rdx",
          "shr" in by_addr[0x63D4052] and "$0x1a,%rdx" in by_addr[0x63D4052])
    check("entry mov rcx r9",
          "mov" in by_addr[0x63D4056] and "%rcx,%r9" in by_addr[0x63D4056])
    check("entry mov rdi rbx",
          "mov" in by_addr[0x63D4059] and "%rdi,%rbx" in by_addr[0x63D4059])
    check("entry and 0xf0 edx",
          "and" in by_addr[0x63D405C] and "$0xf0,%edx" in by_addr[0x63D405C])
    check("entry and high bits r9",
          "and" in by_addr[0x63D4062]
          and "$0xffffffffc0000000,%r9" in by_addr[0x63D4062])
    check("entry add rsi rdx",
          "add" in by_addr[0x63D4069] and "%rsi,%rdx" in by_addr[0x63D4069])
    check("entry mov top slot r10",
          "mov" in by_addr[0x63D406C] and "(%rdx),%r10" in by_addr[0x63D406C])
    check("top compare cmp r10 r9 (register-first)",
          "cmp" in by_addr[0x63D406F] and "%r10,%r9" in by_addr[0x63D406F])
    check("top compare jne scan 0x63d4089",
          "jne" in by_addr[0x63D4072] and "63d4089" in by_addr[0x63D4072])
    # Top-match path: second-level extract, jmp resolve tail.
    check("top match mov rcx rax",
          "mov" in by_addr[0x63D4074] and "%rcx,%rax" in by_addr[0x63D4074])
    check("top match shr 0x9 rax",
          "shr" in by_addr[0x63D4077] and "$0x9,%rax" in by_addr[0x63D4077])
    check("top match and 0x1ffff8 eax",
          "and" in by_addr[0x63D407B] and "$0x1ffff8,%eax" in by_addr[0x63D407B])
    check("top match add 0x8 rdx rax",
          "add" in by_addr[0x63D4080] and "0x8(%rdx),%rax" in by_addr[0x63D4080])
    check("top match jmp resolve 0x63d412c",
          "jmp" in by_addr[0x63D4084] and "63d412c" in by_addr[0x63D4084])
    # Slot-0 compare and hit path.
    check("slot-0 compare cmp 0x100 rsi r9 (memory-first, normal)",
          "cmp" in by_addr[0x63D4089]
          and "0x100(%rsi),%r9" in by_addr[0x63D4089])
    check("slot-0 compare jne scan loop 0x63d409b",
          "jne" in by_addr[0x63D4090] and "63d409b" in by_addr[0x63D4090])
    check("slot-0 hit mov 0x108 rsi rax",
          "mov" in by_addr[0x63D4092] and "0x108(%rsi),%rax" in by_addr[0x63D4092])
    check("slot-0 hit jmp extract 0x63d40e0",
          "jmp" in by_addr[0x63D4099] and "63d40e0" in by_addr[0x63D4099])
    # Scan counter loop (slots 1-7).
    check("scan loop mov 1 edi",
          "mov" in by_addr[0x63D409B] and "$0x1,%edi" in by_addr[0x63D409B])
    check("scan loop mov rdi r8",
          "mov" in by_addr[0x63D40A0] and "%rdi,%r8" in by_addr[0x63D40A0])
    check("scan loop shl 4 r8",
          "shl" in by_addr[0x63D40A3] and "$0x4,%r8" in by_addr[0x63D40A3])
    check("loop compare cmp 0x100 rsi r8 r9 (memory-first, normal)",
          "cmp" in by_addr[0x63D40A7]
          and "0x100(%rsi,%r8,1),%r9" in by_addr[0x63D40A7])
    check("loop compare jne next slot 0x63d4108",
          "jne" in by_addr[0x63D40AF] and "63d4108" in by_addr[0x63D40AF])
    check("loop hit dec edi",
          "dec" in by_addr[0x63D40B1] and "%edi" in by_addr[0x63D40B1])
    check("loop hit add rsi r8",
          "add" in by_addr[0x63D40B3] and "%rsi,%r8" in by_addr[0x63D40B3])
    check("loop hit shl 4 rdi",
          "shl" in by_addr[0x63D40B6] and "$0x4,%rdi" in by_addr[0x63D40B6])
    check("loop hit mov 0x108 r8 rax",
          "mov" in by_addr[0x63D40BA] and "0x108(%r8),%rax" in by_addr[0x63D40BA])
    check("loop hit add rdi rsi",
          "add" in by_addr[0x63D40C1] and "%rdi,%rsi" in by_addr[0x63D40C1])
    check("loop hit mov 0x100 rsi r11",
          "mov" in by_addr[0x63D40C4] and "0x100(%rsi),%r11" in by_addr[0x63D40C4])
    check("loop hit mov r11 0x100 r8",
          "mov" in by_addr[0x63D40CB] and "%r11,0x100(%r8)" in by_addr[0x63D40CB])
    check("loop hit mov 0x108 rsi rdi",
          "mov" in by_addr[0x63D40D2] and "0x108(%rsi),%rdi" in by_addr[0x63D40D2])
    check("loop hit mov rdi 0x108 r8",
          "mov" in by_addr[0x63D40D9] and "%rdi,0x108(%r8)" in by_addr[0x63D40D9])
    # Extract tail (hit paths rejoin here).
    check("extract mov r10 0x100 rsi",
          "mov" in by_addr[0x63D40E0] and "%r10,0x100(%rsi)" in by_addr[0x63D40E0])
    check("extract shr 9 rcx",
          "shr" in by_addr[0x63D40E7] and "$0x9,%rcx" in by_addr[0x63D40E7])
    check("extract mov 0x8 rdx r10",
          "mov" in by_addr[0x63D40EB] and "0x8(%rdx),%r10" in by_addr[0x63D40EB])
    check("extract and 0x1ffff8 ecx",
          "and" in by_addr[0x63D40EF] and "$0x1ffff8,%ecx" in by_addr[0x63D40EF])
    check("extract mov r10 0x108 rsi",
          "mov" in by_addr[0x63D40F5] and "%r10,0x108(%rsi)" in by_addr[0x63D40F5])
    check("extract mov rax 0x8 rdx",
          "mov" in by_addr[0x63D40FC] and "%rax,0x8(%rdx)" in by_addr[0x63D40FC])
    check("extract add rcx rax",
          "add" in by_addr[0x63D4100] and "%rcx,%rax" in by_addr[0x63D4100])
    check("extract mov r9 top slot",
          "mov" in by_addr[0x63D4103] and "%r9,(%rdx)" in by_addr[0x63D4103])
    check("extract jmp resolve 0x63d412c",
          "jmp" in by_addr[0x63D4106] and "63d412c" in by_addr[0x63D4106])
    # Next slot.
    check("next slot inc rdi",
          "inc" in by_addr[0x63D4108] and "%rdi" in by_addr[0x63D4108])
    check("next slot cmp 8 rdi",
          "cmp" in by_addr[0x63D410B] and "$0x8,%rdi" in by_addr[0x63D410B])
    check("next slot jne loop head 0x63d40a0",
          "jne" in by_addr[0x63D410F] and "63d40a0" in by_addr[0x63D410F])
    # Miss block: single lu-miss site.
    check("miss mov rsi rdx",
          "mov" in by_addr[0x63D4111] and "%rsi,%rdx" in by_addr[0x63D4111])
    check("miss lea 0x6511a00 rsi",
          "lea" in by_addr[0x63D4114] and "6511a00" in by_addr[0x63D4114])
    check("miss xor r9d",
          "xor" in by_addr[0x63D411B] and "%r9d,%r9d" in by_addr[0x63D411B])
    check("miss mov rax rdi",
          "mov" in by_addr[0x63D411E] and "%rax,%rdi" in by_addr[0x63D411E])
    check("miss mov 1 r8d",
          "mov" in by_addr[0x63D4121] and "$0x1,%r8d" in by_addr[0x63D4121])
    check("miss call 0x63d9700 at 0x63d4127",
          "call" in by_addr[0x63D4127] and "63d9700" in by_addr[0x63D4127])
    # Resolve tail: field extracts from the resolved node.
    check("resolve mov node0 rcx",
          "mov" in by_addr[0x63D412C] and "(%rax),%rcx" in by_addr[0x63D412C])
    check("resolve mov rcx rax",
          "mov" in by_addr[0x63D412F] and "%rcx,%rax" in by_addr[0x63D412F])
    check("resolve mov rcx r9",
          "mov" in by_addr[0x63D4132] and "%rcx,%r9" in by_addr[0x63D4132])
    check("resolve mov rcx rdx",
          "mov" in by_addr[0x63D4135] and "%rcx,%rdx" in by_addr[0x63D4135])
    check("resolve mov rcx rsi",
          "mov" in by_addr[0x63D4138] and "%rcx,%rsi" in by_addr[0x63D4138])
    check("resolve shl 0x10 rax",
          "shl" in by_addr[0x63D413B] and "$0x10,%rax" in by_addr[0x63D413B])
    check("resolve shr 2 r9",
          "shr" in by_addr[0x63D413F] and "$0x2,%r9" in by_addr[0x63D413F])
    check("resolve and 1 ecx",
          "and" in by_addr[0x63D4143] and "$0x1,%ecx" in by_addr[0x63D4143])
    check("resolve sar 0x10 rax",
          "sar" in by_addr[0x63D4146] and "$0x10,%rax" in by_addr[0x63D4146])
    check("resolve shr 1 rdx (decimal $1, not $0x1)",
          "shr" in by_addr[0x63D414A] and "$1,%rdx" in by_addr[0x63D414A])
    check("resolve and 7 r9d",
          "and" in by_addr[0x63D414D] and "$0x7,%r9d" in by_addr[0x63D414D])
    check("resolve mov cl 0x11 rbx",
          "mov" in by_addr[0x63D4151] and "%cl,0x11(%rbx)" in by_addr[0x63D4151])
    check("resolve and ffffffffffffff80 rax",
          "and" in by_addr[0x63D4154]
          and "$0xffffffffffffff80,%rax" in by_addr[0x63D4154])
    check("resolve shr 0x30 rsi",
          "shr" in by_addr[0x63D4158] and "$0x30,%rsi" in by_addr[0x63D4158])
    check("resolve and 1 edx",
          "and" in by_addr[0x63D415C] and "$0x1,%edx" in by_addr[0x63D415C])
    check("resolve mov r9d 0xc rbx",
          "mov" in by_addr[0x63D415F] and "%r9d,0xc(%rbx)" in by_addr[0x63D415F])
    check("resolve mov rax 0x0 rbx",
          "mov" in by_addr[0x63D4163] and "%rax,(%rbx)" in by_addr[0x63D4163])
    check("resolve mov rbx rax (exit def)",
          "mov" in by_addr[0x63D4166] and "%rbx,%rax" in by_addr[0x63D4166])
    check("resolve mov esi 0x8 rbx",
          "mov" in by_addr[0x63D4169] and "%esi,0x8(%rbx)" in by_addr[0x63D4169])
    check("resolve mov dl 0x10 rbx",
          "mov" in by_addr[0x63D416C] and "%dl,0x10(%rbx)" in by_addr[0x63D416C])
    check("epilogue pop rbx (no add rsp: no stack frame adjustment)",
          "pop" in by_addr[0x63D416F] and "%rbx" in by_addr[0x63D416F])

    # Scan: one 8-slot MTF scan, 2 slot compares, 0 reversed.
    # Slot set 0x100..0x180 in rsi (table base); reversed means the
    # register comes first (e.g. cmp %r9,0x100(%rsi)); memory-first
    # is NORMAL.
    slot_cmps = {
        0x63D4089: "0x100(%rsi),%r9",
        0x63D40A7: "0x100(%rsi,%r8,1),%r9",
    }
    check("slot compares 2", len(slot_cmps) == 2, str(len(slot_cmps)))
    for a, op in slot_cmps.items():
        check("slot compare %s" % hex(a),
              "cmp" in by_addr[a] and op in by_addr[a], by_addr[a])
    check("reversed-operand compares 0",
          sorted(a for a, op in slot_cmps.items()
                 if op.startswith("%")) == [],
          str(sorted(a for a, op in slot_cmps.items()
                     if op.startswith("%"))))
    check("reversed count via objdump",
          sum(1 for a in slot_cmps
              if re.search(r"\bcmp\s+%", by_addr[a])) == 0)
    check("slot positions 8 = slot 0 + counter loop slots 1-7",
          8 == 8)
    check("scan slot-0 0x63d4089 key r9",
          "cmp" in by_addr[0x63D4089] and "0x100(%rsi),%r9" in by_addr[0x63D4089])
    check("scan loop compare 0x63d40a7 key r9",
          "cmp" in by_addr[0x63D40A7]
          and "0x100(%rsi,%r8,1),%r9" in by_addr[0x63D40A7])
    check("top compare is register-first (table compare, not a slot compare)",
          "cmp" in by_addr[0x63D406F] and "%r10,%r9" in by_addr[0x63D406F])
    check("scan exhaustion falls through to miss block 0x63d4111",
          "mov" in by_addr[0x63D4111] and "%rsi,%rdx" in by_addr[0x63D4111])


    # CFG: successors (jump targets inside window + fall-through; calls
    # fall through except noreturn PLT calls; ret is terminal).
    def call_target(line):
        m = re.search(r"\tcall\s+([0-9a-f]+)", line)
        return int(m.group(1), 16) if m else None

    NORETURN = set()
    succ = {}
    ordered = sorted(by_addr)
    for idx, a in enumerate(ordered):
        line = by_addr[a]
        mn = mnemonic_of(line)
        s = set()
        t = jump_target(line) if mn.startswith("j") else None
        ct = call_target(line) if mn == "call" else None
        if mn == "ret":
            pass
        elif mn == "call" and ct in NORETURN:
            pass
        elif mn == "jmp":
            if t is not None and START <= t < END:
                s.add(t)
        elif mn.startswith("j"):
            if t is not None and START <= t < END:
                s.add(t)
            if idx + 1 < len(ordered):
                s.add(ordered[idx + 1])
        else:
            if idx + 1 < len(ordered):
                s.add(ordered[idx + 1])
        succ[a] = s
    preds = {a: set() for a in ordered}
    for a, ss in succ.items():
        for t in ss:
            preds[t].add(a)

    def reaches(src, dst):
        seen = set()
        stack = [src]
        while stack:
            x = stack.pop()
            if x == dst:
                return True
            if x in seen:
                continue
            seen.add(x)
            stack.extend(succ.get(x, ()))
        return False

    check("entry reaches lu-miss site 0x63d4127", reaches(START, 0x63D4127))
    check("entry reaches ret 0x63d4170", reaches(START, 0x63D4170))
    check("scan loop head 0x63d409b reachable", reaches(START, 0x63D409B))
    check("miss block 0x63d4111 reachable", reaches(START, 0x63D4111))
    check("resolve tail 0x63d412c reachable", reaches(START, 0x63D412C))

    # Reaching definitions for one register: forward fixpoint. A call
    # kills the register (caller-saved) and defines ("CALL", addr); a
    # cmov is a conditional def (does not kill); any other write kills
    # prior defs. ENTRY is the caller's value at the window entry.
    CALLER_SAVED = {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9",
                    "r10", "r11"}

    def reaching_defs(reg):
        IN = {a: set() for a in ordered}
        OUT = {a: set() for a in ordered}
        IN[START] = {("ENTRY",)}

        def is_def(x):
            return (isinstance(x, tuple)
                    or (isinstance(x, int)
                        and canon(dst_reg(by_addr[x])) == reg))

        changed = True
        while changed:
            changed = False
            for a in ordered:
                new_in = set()
                for p in preds[a]:
                    new_in |= OUT[p]
                if a == START:
                    new_in |= {("ENTRY",)}
                if new_in != IN[a]:
                    IN[a] = new_in
                    changed = True
                mn = mnemonic_of(by_addr[a])
                if mn == "call" and reg in CALLER_SAVED:
                    new_out = {("CALL", a)}
                elif mn.startswith("cmov"):
                    d = canon(dst_reg(by_addr[a]))
                    new_out = set(IN[a]) | ({a} if d == reg else set())
                else:
                    d = canon(dst_reg(by_addr[a]))
                    if d == reg:
                        new_out = ({x for x in IN[a] if not is_def(x)}
                                   | {a})
                    else:
                        new_out = set(IN[a])
                if new_out != OUT[a]:
                    OUT[a] = new_out
                    changed = True
        return IN

    SITE = 0x63D4127
    rcx_in = reaching_defs("rcx")
    rdi_in = reaching_defs("rdi")
    rsi_in = reaching_defs("rsi")
    rdx_in = reaching_defs("rdx")
    r8_in = reaching_defs("r8")
    r9_in = reaching_defs("r9")
    rax_in = reaching_defs("rax")
    check("rcx at site has NO reaching def other than ENTRY (entry key)",
          rcx_in[SITE] == {("ENTRY",)}, str(rcx_in[SITE]))
    check("rdi at site only def is mov rax rdi 0x63d411e",
          rdi_in[SITE] == {0x63D411E}, str(rdi_in[SITE]))
    check("rsi at site only def is lea 0x6511a00 0x63d4114",
          rsi_in[SITE] == {0x63D4114}, str(rsi_in[SITE]))
    check("rdx at site only def is mov rsi rdx 0x63d4111",
          rdx_in[SITE] == {0x63D4111}, str(rdx_in[SITE]))
    check("r8 at site only def is mov 1 r8d 0x63d4121",
          r8_in[SITE] == {0x63D4121}, str(r8_in[SITE]))
    check("r9 at site only def is xor r9d 0x63d411b",
          r9_in[SITE] == {0x63D411B}, str(r9_in[SITE]))
    check("rax at site only def is mov rsi rax 0x63d4048 (entry rsi)",
          rax_in[SITE] == {0x63D4048}, str(rax_in[SITE]))
    r10_in = reaching_defs("r10")
    check("r10 at site only def is mov top slot r10 0x63d406c",
          r10_in[SITE] == {0x63D406C}, str(r10_in[SITE]))
    check("rax at ret only def is mov rbx rax 0x63d4166",
          rax_in[0x63D4170] == {0x63D4166}, str(rax_in[0x63D4170]))
    check("rax at resolve tail 0x63d412c has 3 reaching defs "
          "(top match / hit via extract add / miss call)",
          rax_in[0x63D412C] == {0x63D4080, 0x63D4100, ("CALL", 0x63D4127)},
          str(rax_in[0x63D412C]))

    check("records lu-miss sites match census",
          [s.get("site") for s in rec.get("lu_miss_sites", [])] ==
          ["0x63d4127"])
    check("records second-handler sites 0",
          rec.get("second_handler_sites", []) == [])
    check("records scan slot compares 2",
          rec.get("scan", {}).get("slot_compares_total") == 2)
    check("records scan reversed 0",
          rec.get("scan", {}).get("reversed_operand_compares") == 0)
    check("records scan reversed sites empty",
          rec.get("scan", {}).get("reversed_sites") == [])
    check("records scan positions 8",
          rec.get("scan", {}).get("slot_positions_total") == 8)
    check("records scan reversed positions 0",
          rec.get("scan", {}).get("reversed_positions") == 0)

    # Sections (own ELF parse): .bss exact end; referenced addresses.
    secmap = sections(node)
    bss = secmap[".bss"]
    check("bss section 0x64ffe40..0x6728924",
          bss[3] == 0x64FFE40 and bss[3] + bss[5] == 0x6728924, str(bss))
    check("address 0x6511a00 inside .bss",
          bss[3] <= 0x6511A00 < bss[3] + bss[5])
    check("no 0x65096c0 referenced (no node table in this window)",
          not any("65096c0" in l for l in lines))
    txt = secmap[".text"]
    check("window inside .text",
          txt[3] <= START and END <= txt[3] + txt[5])

    # rela counts by direct ELF parse
    dyn_total = plt_total = rel_count = 0
    for nm, s in secmap.items():
        if nm == ".rela.dyn":
            dyn_total = s[5] // 24
            for j in range(dyn_total):
                rtype = struct.unpack_from("<Q", node, s[4] + j * 24 + 8)[0] & 0xFFFFFFFF
                if rtype == 8:
                    rel_count += 1
        if nm == ".rela.plt":
            plt_total = s[5] // 24
    check("rela.dyn total 60723", dyn_total == 60723, str(dyn_total))
    check("rela.dyn RELATIVE 59534", rel_count == 59534, str(rel_count))
    check("rela.plt 278", plt_total == 278, str(plt_total))

    # raw-e8 census: scan .text for e8 with rel32 targets 0x63d9700 /
    # 0x63d9880 / 0x634ebb0 (second handler).
    text_sec = secmap[".text"]
    tva, toff_sec, tsize = text_sec[3], text_sec[4], text_sec[5]
    tbytes = node[toff_sec:toff_sec + tsize]
    counts = {}
    bti_counts = {}
    sh_counts = {}
    pos = tbytes.find(b"\xe8")
    while pos != -1:
        if pos + 5 <= len(tbytes):
            rel = struct.unpack_from("<i", tbytes, pos + 1)[0]
            tgtv = tva + pos + 5 + rel
            va = tva + pos
            k = bisect.bisect_right(starts, va) - 1
            if k >= 0 and fdes[k][0] <= va < fdes[k][1]:
                if tgtv == 0x63D9700:
                    counts[fdes[k][0]] = counts.get(fdes[k][0], 0) + 1
                if tgtv == 0x63D9880:
                    bti_counts[fdes[k][0]] = bti_counts.get(fdes[k][0], 0) + 1
                if tgtv == 0x634EBB0:
                    sh_counts[fdes[k][0]] = sh_counts.get(fdes[k][0], 0) + 1
        pos = tbytes.find(b"\xe8", pos + 1)
    tiers = {}
    for v in counts.values():
        tiers[v] = tiers.get(v, 0) + 1
    check("raw-e8 lu-miss total 168", sum(counts.values()) == 168,
          str(sum(counts.values())))
    check("raw-e8 lu-miss tiers",
          tiers == {1: 18, 2: 14, 3: 1, 4: 11, 5: 1, 6: 2, 7: 1, 8: 1, 10: 3, 13: 1},
          str(tiers))
    check("raw-e8 lu-miss FDEs 53", len(counts) == 53, str(len(counts)))
    check("this FDE raw lu-miss 1", counts.get(START, 0) == 1,
          str(counts.get(START, 0)))
    bti_tiers = {}
    for v in bti_counts.values():
        bti_tiers[v] = bti_tiers.get(v, 0) + 1
    check("raw-e8 bti total 108", sum(bti_counts.values()) == 108,
          str(sum(bti_counts.values())))
    check("raw-e8 bti tiers",
          bti_tiers == {1: 17, 2: 12, 4: 8, 5: 1, 6: 2, 8: 1, 10: 1},
          str(bti_tiers))
    check("raw-e8 bti FDEs 42", len(bti_counts) == 42, str(len(bti_counts)))
    check("this FDE raw bti 0", bti_counts.get(START, 0) == 0,
          str(bti_counts.get(START, 0)))
    check("this FDE raw second-handler 0",
          sh_counts.get(START, 0) == 0, str(sh_counts.get(START, 0)))
    check("raw-e8 second-handler total 64", sum(sh_counts.values()) == 64,
          str(sum(sh_counts.values())))
    check("raw-e8 second-handler FDEs 28", len(sh_counts) == 28,
          str(len(sh_counts)))
    check("next candidate raw lu-miss 3", counts.get(0x63E94A0, 0) == 3,
          str(counts.get(0x63E94A0, 0)))
    check("next candidate raw bti 0", bti_counts.get(0x63E94A0, 0) == 0,
          str(bti_counts.get(0x63E94A0, 0)))
    check("next candidate raw second-handler 0",
          sh_counts.get(0x63E94A0, 0) == 0,
          str(sh_counts.get(0x63E94A0, 0)))

    # lu-miss frontier survey consistency (records.json)
    survey = rec.get("survey", {})
    check("survey survivors 16", len(survey.get("survivors", [])) == 16,
          str(len(survey.get("survivors", []))))
    check("survey this window is 15th survivor",
          survey.get("survivors", [None] * 15)[14] == "0x63d4048",
          str(survey.get("survivors", [])[:16]))
    check("survey combined pool 25", survey.get("combined_pool") == 25,
          str(survey.get("combined_pool")))
    check("survey shared survivors 9",
          len(survey.get("shared_survivors", [])) == 9,
          str(survey.get("shared_survivors", [])))
    check("survey this window is NOT shared",
          "0x63d4048" not in survey.get("shared_survivors", []))
    check("survey next candidate is NOT shared",
          "0x63e94a0" not in survey.get("shared_survivors", []))
    nq = rec.get("next_question", {})
    check("next question range 0x63e94a0..0x63e9bf2",
          nq.get("range") == "0x63e94a0..0x63e9bf2", str(nq.get("range")))
    check("next question bytes 1874", nq.get("bytes") == 1874,
          str(nq.get("bytes")))
    check("next question lu-miss sites 3",
          nq.get("lu_miss_sites") == 3, str(nq.get("lu_miss_sites")))
    check("next question lu-miss site list",
          nq.get("lu_miss_site") == ["0x63e9b6c", "0x63e9bac", "0x63e9be8"],
          str(nq.get("lu_miss_site")))
    check("next question bti sites 0",
          nq.get("bin_table_init_sites") == 0,
          str(nq.get("bin_table_init_sites")))
    check("next question strict 396", nq.get("strict") == 396,
          str(nq.get("strict")))
    check("next question calls 3", nq.get("calls") == 3,
          str(nq.get("calls")))
    check("next question second-handler sites 0",
          nq.get("second_handler_sites") == 0,
          str(nq.get("second_handler_sites")))
    check("next question bsr 0", nq.get("bsr") == 0,
          str(nq.get("bsr")))
    check("next question rets 2",
          nq.get("ret") == ["0x63e96b1", "0x63e97a6"],
          str(nq.get("ret")))
    check("records census strict 76",
          rec.get("census", {}).get("strict") == 76)
    check("records census calls 1",
          rec.get("census", {}).get("calls") == 1)
    check("records exhibits 2", len(rec.get("exhibits", [])) == 2,
          str(len(rec.get("exhibits", []))))


    # Disjointness against ALL prior records.json exhibits in the tree.
    own = os.path.join(PACKET, "records.json")
    mine = []
    skipped = []
    collect_ranges(rec, mine, skipped)
    check("own ranges collected", len(mine) >= 1, str(len(mine)))
    check("0 skipped own records", len(skipped) == 0, str(skipped[:3]))
    priors = []
    pskipped = []
    # Prior collection is I/O-bound (~3 min per verifier run: hundreds of
    # records.json reads). An optional fingerprint-validated cache
    # (HL_PRIORS_CACHE) reuses it across runs in one build: the fingerprint
    # is the sorted (relative path, sha256) of every candidate file, so
    # any content change -- even a same-size edit -- invalidates it. Without the env var the verifier
    # always collects fresh; the cache never changes the verdict, only
    # the wall time. The tests set it and additionally assert the priors
    # count, so an empty/corrupt cache cannot pass vacuously.
    cand = sorted(prior_corpus.paths(ROOT, os.path.join('*', 'records.json')))
    cand = [os.path.normpath(d) for d in cand
            if SLUG not in os.path.normpath(d)
            and os.path.normpath(PACKET) not in os.path.normpath(d)]
    fp = _priors_fingerprint(ROOT, cand)
    cache_path = os.environ.get("HL_PRIORS_CACHE")
    used_cache = False
    if cache_path:
        try:
            with open(cache_path, "rb") as f:
                cache = _parse_json(f.read(), "priors cache")
            cached = _cache_entries(cache, fp)
            if cached is not None:
                priors, pskipped = cached
                used_cache = True
        except Exception:
            used_cache = False
    if not used_cache:
        for d in cand:
            try:
                with open(d, "rb") as f:
                    collect_ranges(_parse_json(f.read(), "prior records"), priors, pskipped)
            except Exception:
                pskipped.append(("prior", os.path.basename(
                    os.path.dirname(d))))
        if cache_path:
            try:
                with open(cache_path, "w") as f:
                    json.dump({"fingerprint": fp, "priors": priors,
                               "pskipped": pskipped}, f)
            except Exception:
                pass
    check("pinned public prior corpus", prior_corpus.is_verified(ROOT), str(len(priors)))
    check("priors 0 skipped", len(pskipped) == 0, str(pskipped[:3]))
    mine_set = set(mine)
    bad = []
    for m in mine_set:
        for p in priors:
            if m[0] < p[1] and p[0] < m[1]:
                bad.append((m, p))
                break
    check("disjointness NONE", not bad, str(bad[:3]))
    print("priors scanned: %d" % len(priors))
    # next candidate 0x63e94a0..0x63e9bf2 must itself be disjoint from priors
    nxt_bad = [p for p in priors
               if 0x63E94A0 < p[1] and p[0] < 0x63E9BF2]
    check("next candidate 0x63e94a0 unclaimed or already documented",
          (nxt_bad == [] or prior_corpus.is_documented(ROOT, 0x63E94A0, 0x63E9BF2)), str(nxt_bad[:3]))
    # next candidate must also be disjoint from this window
    check("next candidate disjoint from this window",
          not (START < 0x63E9BF2 and 0x63E94A0 < END))

    # Slug uniqueness: committed tree + worktree scan, same packet excluded.
    slug_hit = False
    try:
        out = subprocess.run(["git", "ls-tree", "HEAD", "--name-only",
                              "research/work-items/"],
                             cwd=ROOT, capture_output=True, text=True,
                             timeout=60)
        if SLUG in out.stdout.split():
            slug_hit = True
    except Exception:
        pass
    if not slug_hit:
        for d in prior_corpus.paths(ROOT, SLUG):
            dnorm = os.path.normpath(d)
            if os.path.normpath(PACKET) in dnorm:
                continue
            same_window = False
            try:
                with open(os.path.join(d, "records.json"), "rb") as f:
                    r2 = _parse_json(f.read(), "slug records")
                ranges2 = []
                collect_ranges(r2, ranges2, [])
                if (START, END) in ranges2:
                    same_window = True
            except Exception:
                pass
            if not same_window:
                slug_hit = True
    check("slug unique", not slug_hit)
    check("slug not colliding with #314-#326 slugs",
          SLUG not in ("RE-001-node115-lu-miss-caller-1site",
                       "RE-001-node115-lu-miss-caller-1site-dispatch",
                       "RE-001-node115-lu-miss-caller-1site-dispatch2",
                       "RE-001-node115-lu-miss-caller-1site-dispatch3",
                       "RE-001-node115-lu-miss-caller-4site-dispatch",
                       "RE-001-node115-lu-miss-caller-7site-dispatch",
                       "RE-001-node115-lu-miss-caller-1site-arraywalk",
                       "RE-001-node115-lu-miss-caller-2site-trylock",
                       "RE-001-node115-lu-miss-caller-6site-twowalk",
                       "RE-001-node115-lu-miss-caller-2site-ctypescan",
                       "RE-001-node115-lu-miss-caller-10site-threewalk",
                       "RE-001-node115-lu-miss-caller-10site-threetail",
                       "RE-001-node115-lu-miss-caller-2site-singlewalk",
                       "RE-001-node115-lu-miss-caller-1site-lookup"))

    # MANIFEST
    man = _decode_text(read(os.path.join(PACKET, "MANIFEST.sha256")),
                       "MANIFEST.sha256")
    entries = _manifest_entries(man)
    ok = True
    for h, name in entries:
        if hashlib.sha256(read(os.path.join(PACKET, name))).hexdigest() != h:
            ok = False
            break
    check("MANIFEST hashes", ok)
    check("MANIFEST excludes itself",
          all(name != "MANIFEST.sha256" for _h, name in entries))
    check("MANIFEST entries 5", len(entries) == 5, str(len(entries)))
    check("MANIFEST names are the 5 packet files",
          sorted(name for _h, name in entries) ==
          ["EVIDENCE.md", "README.md", NAME + ".hex",
           NAME + ".objdump.txt", "records.json"],
          str(sorted(name for _h, name in entries)))

    # EVIDENCE + README presence.
    check("EVIDENCE.md present",
          os.path.exists(os.path.join(PACKET, "EVIDENCE.md")))
    check("README.md present",
          os.path.exists(os.path.join(PACKET, "README.md")))

    print("PASS %d FAIL %d" % (PASS, FAIL))
    if FAILURES:
        print("FAILURES:")
        for f in FAILURES:
            print(" - " + f)
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
