#!/usr/bin/env python3
"""Pin the parent traits/roles of the accessor/store/clone bodies
that the shared-Debug-vtable census (RE-005 node115, PR #3141)
recorded as its closing boundary.

The census catalogued 33 reference sites whose bodies return,
store, or clone the (data, vtable) pair of an error trait object,
but did not say which parent trait or concrete type each body
serves.  This tool re-derives every parent vtable from the binary
(relocation-applied .data.rel.ro headers), names the slot layout
of the shared parent family, and records the identification
evidence (Debug/Display string pins, per-type 16-byte constants,
panic Locations, vtable xrefs) for the five
enum-accessor parents, the six field-accessor parents, the seven
pair-store bodies and the three pair-clone bodies.

Usage:
    python3 tools/accessor_parents.py generate
    python3 tools/accessor_parents.py check
"""


def strict_int(value, base=None):
    if base is not None:
        if isinstance(base, bool) or not isinstance(base, int):
            raise TypeError("strict_int() base must be an int")
        if base != 0 and not 2 <= base <= 36:
            raise ValueError("strict_int() base must be 0 or 2..36")
    if isinstance(value, bool):
        raise TypeError("strict_int() refuses bool packet integers")
    if isinstance(value, int):
        if base is not None:
            raise TypeError("int() can't convert non-string with explicit base")
        return int(value)
    if not isinstance(value, str):
        raise TypeError(
            f"strict_int() refuses {type(value).__name__} packet integers")
    effective = 10 if base is None else base
    body = value[1:] if value.startswith("-") else value
    if not body:
        raise ValueError(f"malformed packet integer: {value!r}")
    digits, digit_base = body, effective
    prefix = body[:2].lower()
    if prefix in ("0x", "0o", "0b"):
        prefix_base = {"0x": 16, "0o": 8, "0b": 2}[prefix]
        if effective not in (0, prefix_base):
            raise ValueError(f"malformed packet integer: {value!r}")
        digits, digit_base = body[2:], prefix_base
    elif effective == 0:
        digit_base = 10
        if len(body) > 1 and body[0] == "0":
            raise ValueError(f"malformed packet integer: {value!r}")
    if not digits:
        raise ValueError(f"malformed packet integer: {value!r}")
    for char in digits:
        if "0" <= char <= "9":
            digit = ord(char) - 48
        elif "a" <= char <= "z":
            digit = ord(char) - 87
        elif "A" <= char <= "Z":
            digit = ord(char) - 55
        else:
            raise ValueError(f"malformed packet integer: {value!r}")
        if digit >= digit_base:
            raise ValueError(f"malformed packet integer: {value!r}")
    return int(value, effective)

import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 105_896_032
TARGET = Path("artifacts/node/115/hl-node")
PACKET = Path("research/work-items/RE-005-node115-accessor-parent-traits")

DESCRIPTION_TEXT = b"description() is deprecated; use Display"

# The io-error vtable and the ErrorStack vtable of the std-CGU
# instance. Other codegen units return their own copies, pinned per
# body below.
IO_VTABLE = 0x63F8F58
ERRORSTACK_VTABLE = 0x63F8FD0
NONE_BODY = 0x14C5840  # 3-byte `xor eax,eax; ret` pair-null body
IO_DEBUG_STUB = 0x5CA5610  # +0x18 of every io-error vtable copy
ERRORSTACK_DISPLAY = 0x5BAD270  # +0x20 of every ErrorStack copy
# --- pinned identification evidence -------------------------------------

# (string va, expected prefix) pairs read out of the bodies by hand.
# The fmt pieces are (ptr, len) slices into packed string blobs, so
# each va is the start of the named piece, not of a NUL-terminated
# string.
P2_DEBUG_STRINGS = [(0x4645E7, b"Error"), (0x459E80, b"code"),
                    (0x464B87, b"cause")]
P5_DEBUG_STRINGS = [(0x94DFBA, b"Error"), (0x459E80, b"code"),
                    (0x94DFBF, b"cause")]
P1_DISPLAY_STRINGS = [
    (0x7E03F0, b"at least one certificate must be provided"),
    (0x7E042F, b"expected PKCS#8 PEM"),
]
ERRORSTACK_DEBUG_STRINGS = [(0x464B7D, b"ErrorStack"),
                            (0x46E7C4, b"(")]
ERRORSTACK_DISPLAY_STRINGS = [(0x93F86F, b"OpenSSL error"),
                              (0x93F87C, b", ")]

# Enum-accessor parents in census order (P1..P5 of the analysis):
# base -> (identity, basis)
ENUM_IDENTITIES = {
    0x63F9240: (
        "vendored native-tls OpenSSL backend error enum "
        "(imp/openssl.rs Error)",
        "40-byte Self; Debug body 0x475bee0 dispatches through a "
        "4-entry jump table writing the variant names Normal / Ssl "
        "/ EmptyChain / NotPkcs8 in declaration order; Display body "
        "0x475c850 writes the native-tls identity strings and "
        "delegates to the ErrorStack Display; drop 0x14c4a90 "
        "dispatches on the same marker words"),
    0x63F9150: (
        "openssl::ssl::Error",
        "32-byte Self; Debug body 0x14cafa0 writes the struct name "
        "Error with fields code (ErrorCode at +0x18) and cause "
        "(the tagged word at +0); Display is the shared openssl "
        "error Display body 0x5badac0; drop 0x14c4f20 frees the "
        "ErrorStack Vec at +0 or tail-drops the io error at +8 "
        "by the same tag word the accessors read"),
    0x640E648: (
        "vendored native-tls OpenSSL backend error enum "
        "(imp/openssl.rs Error), tokio-side instantiation",
        "same Debug body 0x475bee0 and Display body 0x475c850 as "
        "the 0x63f9240 parent; the surrounding bodies panic in "
        "z_vendor/tokio-native-tls/src/lib.rs (line 124)"),
    0x644E7F8: (
        "vendored native-tls OpenSSL backend error enum "
        "(imp/openssl.rs Error), further instantiation",
        "same Debug body 0x475bee0 and Display body 0x475c850 as "
        "the 0x63f9240 parent; own drop 0x2c954f0 of the same "
        "marker-dispatch template"),
    0x64C7438: (
        "openssl::ssl::Error, further instantiation",
        "Debug body 0x5d01740 writes the same struct name Error "
        "and the same field names code / cause as 0x14cafa0; "
        "Display is the shared openssl error Display body "
        "0x5badac0; drop 0x5d01340"),
}

# (io vtable, ErrorStack vtable) returned by each enum parent's
# source (+0x30) and cause (+0x48) bodies.
ENUM_RETURNS = {
    0x63F9240: {0x30: (0x63F8F58, 0x63F8FD0),
                0x48: (0x63F8F58, 0x63F8FD0)},
    0x63F9150: {0x30: (0x63F8F58, 0x63F8FD0),
                0x48: (0x63F8F58, 0x63F8FD0)},
    0x640E648: {0x30: (0x640E4E0, 0x640E558),
                0x48: (0x640D678, 0x640D6F0)},
    0x644E7F8: {0x30: (0x644E600, 0x644E678),
                0x48: (0x644E600, 0x644E678)},
    0x64C7438: {0x30: (0x64C74F0, 0x64C7568),
                0x48: (0x64C7348, 0x64C73C0)},
}

# Field-accessor parents (Q1..Q5 plus the std-CGU instance): the
# io-returning accessor of the census sits in one of the six-method
# groups that follow the vtable in .data.rel.ro.
FIELD_PARENTS = [0x6444B60, 0x64845C0, 0x6494F80, 0x6496A80,
                 0x649E3F0, 0x63FA140]
FIELD_ACCESSOR_SLOT = {0x6444B60: 0xF0, 0x64845C0: 0xF0,
                       0x6494F80: 0x90, 0x6496A80: 0xF0,
                       0x649E3F0: 0xF0, 0x63FA140: 0x270}
FIELD_OFFSET = 0x38
# The io-error vtable copy each accessor returns, and the vtable the
# pair-return body of the same group returns.
FIELD_ACCESSOR_VTABLE = {0x6444B60: 0x64445C0, 0x64845C0: 0x64842F0,
                         0x6494F80: 0x6494E90, 0x6496A80: 0x6496828,
                         0x649E3F0: 0x649E030, 0x63FA140: 0x63F8F58}
FIELD_GROUP_BOX = {0x6444B60: 0x6444890, 0x64845C0: 0x6484548,
                   0x6494F80: 0x6494F08, 0x6496A80: 0x6496A08,
                   0x649E3F0: 0x649E300, 0x63FA140: 0x63F9C18}
# The Debug slot of every field parent jumps through this .got cell to
# the body that loads the anyhow fmt.rs:54 and error.rs:939 Locations.
ANYHOW_DEBUG_SLOT = 0x64DFC18
ANYHOW_DEBUG_BODY = 0x14566A0
ANYHOW_LOCATIONS = [(0x145698D, 0x63F7228, b"anyhow/src/fmt.rs", 54),
                    (0x1456A45, 0x63F7258, b"anyhow/src/error.rs", 939)]

# Pair-store bodies: body -> (io vtable, bytes of the mov that stores
# it, sites of the lea that loads it).
_RBX_8 = "48894308"  # mov [rbx+0x8],rax
STORE_BODIES = {
    0x15E12A0: (0x63F8F58, _RBX_8, [0x15E1315, 0x15E1354]),
    0x1741D30: (0x640E4E0, _RBX_8, [0x1741DA9, 0x1741E07]),
    0x2CCA8D0: (0x644E600, _RBX_8, [0x2CCA949, 0x2CCA9A7]),
    0x2CCAAF0: (0x644E600, _RBX_8, [0x2CCAB69, 0x2CCABC7]),
    0x2E73C80: (0x6455A88, _RBX_8, [0x2E73CF9, 0x2E73D57]),
    # mov [r14+0x20],rax
    0x2E7DB50: (0x645B320, "49894620", [0x2E7DCF5, 0x2E7E063]),
    0x2E86150: (0x645B320, _RBX_8, [0x2E861C5, 0x2E86223]),
}
RESULT_STORE_BODY = 0x2E7DB50
# Bodies the census calls pair-clones, in the same form.
CLONE_BODIES = {
    0x15AEA00: (0x63F8F58, "49894718", [0x15AEA60]),  # [r15+0x18]
    0x1750FB0: (0x640E4E0, "4989442418", [0x1751024]),  # [r12+0x18]
    0x2B11B80: (0x644E600, "49894718", [0x2B11BE0]),  # [r15+0x18]
}

# The rip-relative reference into each field parent, measured with a
# full .text scan of the pinned binary: exactly one per vtable, in the
# pair-return body of one of the groups that follow it.
XREF_SITES = {0x6444B60: 0x2A01C33, 0x64845C0: 0x4302FF3,
              0x6494F80: 0x4747153, 0x6496A80: 0x4775A73,
              0x649E3F0: 0x4ECDF53, 0x63FA140: 0x14CB9B3}

BOUNDARY = [
    "The six field-accessor parents are vtables of the vendored "
    "anyhow error box (their Debug slot reaches the body carrying the "
    "anyhow fmt.rs:54 and error.rs:939 Locations). The payload type "
    "boxed behind each of the six vtables is not named here, and none "
    "of the six is the box of the io error itself: the group holding "
    "the io accessor names a different vtable in its pair return.",
    "For the native-tls enum parents the variant-to-arm "
    "correspondence of the source() slots is pinned only at the "
    "level of the observed words: word 0x8000000000000000 yields "
    "(self+8, io vtable), a small/pointer word yields (self+0, "
    "ErrorStack vtable), 0x8000000000000001 and words >= "
    "0x8000000000000002 yield None.  Which named variant owns the "
    "small-word arm is not asserted: the Debug jump table maps "
    "the small-word arm to Ssl (formatting the value at +0x20) "
    "while the accessor returns the word at +0 as an ErrorStack.",
    "The pair-store and pair-clone bodies (215-3229 bytes) carry no "
    "panic Location of their own except 0x2e7db50 (socket2 "
    "socket.rs:105 and the hyper-fork HTTP connect code); their "
    "stores and vtables are pinned, their source-level identities "
    "are not.",
    "Two slot bodies are shared between the io vtable 0x63f8f58 of "
    "the census packet and the parents of the same codegen unit (the "
    "+0x40 description body 0x14c5750 and the +0x50 provide body "
    "0x14c58a0); the +0x38 TypeId writers are per type. They appear "
    "here only as slot-role evidence for the parents; the io-vtable "
    "census itself is PR #3141's subject and is not re-claimed.",
]


# One validated identity reader for the whole census. The helpers below
# used to read the binary ad hoc: first-match section lookups (a duplicate
# .rela.dyn/.data.rel.ro silently decided which bytes were pinned, a
# missing one raised StopIteration), any section answering a VA read
# (SHT_NOBITS bytes that occupy no file space, a non-allocated debug
# section, an ambiguous overlapping mapping, a read spanning two
# sections), relocation records accepted however spelled (truncated
# tail crashing in struct, duplicate slots last-wins, a RELATIVE record
# carrying a symbol or a negative addend, slots outside allocated
# file-backed storage), non-RELATIVE relocated cells read as their raw
# bytes, a header scan that read past the end of .data.rel.ro, vtable
# extents walking past the section, and scalar/JSON spellings (hx(-1),
# canonical NaN) the record could never have meant. Every identity fact
# now passes the same exact-type, one-section, one-mapping checks, and
# refuses with ValueError instead of attesting to a shadowed reading.
_SHT_PROGBITS = 1
_SHT_RELA = 4
_SHT_NOBITS = 8
_SHF_WRITE = 1
_SHF_ALLOC = 2
_R_RELATIVE = 8
_ALIGNMENTS = (1, 2, 4, 8, 16, 32, 64, 128)
_SLOT_OFFSETS = (0x18, 0x20, 0x28, 0x30, 0x38, 0x40, 0x48, 0x50)


def require(condition: bool, message: str) -> None:
    if type(condition) is not bool:
        raise ValueError(f'requirement is not a boolean: {condition!r}')
    if not condition:
        raise ValueError(message)


def _exact_int(value, what: str, minimum: int = 0,
               maximum: int = None) -> int:
    require(type(value) is int and value >= minimum
            and (maximum is None or value <= maximum),
            f'{what} is not an exact integer in range: {value!r}')
    return value


def hx(value: int) -> str:
    return f"0x{_exact_int(value, 'hex value', 0, (1 << 64) - 1):x}"


def _only_section(data: bytes, name: str) -> dict:
    matches = [s for s in sections(data) if s['name'] == name]
    require(len(matches) == 1,
            f'expected exactly one {name} section, found {len(matches)}')
    return matches[0]


def _mapped_offsets(data: bytes, va: int, size: int) -> set:
    return {s['offset'] + va - s['address'] for s in sections(data)
            if s['type'] != _SHT_NOBITS and s['flags'] & _SHF_ALLOC
            and s['address'] <= va
            and va + size <= s['address'] + s['size']}


def read(data: bytes, va: int, size: int) -> bytes:
    """Bytes at `va` from its one allocated, file-backed mapping."""
    require(type(data) is bytes, 'binary is not exact bytes')
    _exact_int(va, 'read address')
    _exact_int(size, 'read size', 1)
    offsets = _mapped_offsets(data, va, size)
    require(len(offsets) == 1, f'unmapped or ambiguous read at {hx(va)}')
    offset = offsets.pop()
    return data[offset:offset + size]


def relocations(data: bytes) -> dict:
    sec = _only_section(data, '.rela.dyn')
    require(sec['type'] == _SHT_RELA and bool(sec['flags'] & _SHF_ALLOC),
            '.rela.dyn is not an allocated SHT_RELA section')
    require(sec['size'] % 24 == 0, '.rela.dyn has a truncated record')
    out = {"map": {}}
    allocated = [(s['address'], s['address'] + s['size'])
                 for s in sections(data) if s['flags'] & _SHF_ALLOC]
    raw = data[sec["offset"]:sec["offset"] + sec["size"]]
    for i in range(0, len(raw), 24):
        off, info, addend = struct.unpack_from("<QQq", raw, i)
        typ, sym = info & 0xFFFFFFFF, info >> 32
        require(off % 8 == 0, f'unaligned relocation slot {hx(off)}')
        require(off not in out['map'], f'duplicate relocation slot {hx(off)}')
        # A slot may sit in allocated NOBITS storage (R_X86_64_COPY
        # slots live in .bss); it may not sit outside allocated storage
        # or in a non-allocated section the loader never relocates.
        require(any(lo <= off and off + 8 <= hi for lo, hi in allocated),
                f'relocation slot {hx(off)} is not in allocated storage')
        if typ == _R_RELATIVE:
            require(sym == 0 and 0 <= addend < 1 << 64,
                    f'RELATIVE relocation at {hx(off)} is not a plain VA')
        out["map"][off] = {"type": typ, "addend": addend}
    return out


def _rel_map(rel: dict) -> dict:
    require(type(rel) is dict and set(rel) == {'map'}
            and type(rel['map']) is dict,
            'relocation map is not the reader shape')
    for va, entry in rel['map'].items():
        _exact_int(va, 'relocation slot', 0, (1 << 64) - 1)
        require(va % 8 == 0 and type(entry) is dict
                and set(entry) == {'type', 'addend'}
                and type(entry['type']) is int
                and 0 <= entry['type'] < 1 << 32
                and type(entry['addend']) is int,
                f'malformed relocation record at {va!r}')
        if entry['type'] == _R_RELATIVE:
            require(0 <= entry['addend'] < 1 << 64,
                    f'RELATIVE relocation at {hx(va)} is not a plain VA')
        else:
            # Elf64_Rela r_addend is a signed qword (Sxword); the
            # RELATIVE arm above keeps its plain-VA spelling.
            require(-(1 << 63) <= entry['addend'] < 1 << 63,
                    f'relocation addend at {hx(va)} is not a signed qword')
    return rel['map']


def _fde_map(fdes: dict) -> dict:
    require(type(fdes) is dict, 'body map is not an object')
    for va, row in fdes.items():
        _exact_int(va, 'body address', 0, (1 << 64) - 1)
        require(type(row) is dict
                and row.get('start') == va and type(row.get('start')) is int
                and type(row.get('end')) is int and va < row['end'] <= 1 << 64
                and type(row.get('bytes')) is int
                and row['bytes'] == row['end'] - va,
                f'malformed body record at {va!r}')
    return fdes


def body_map(data: bytes) -> dict:
    _, rows, _ = fde_extents(data)
    require(type(rows) is list, 'FDE rows are not a list')
    out = {}
    for row in rows:
        require(type(row) is dict and 'start' in row and 'end' in row,
                f'malformed FDE row: {row!r}')
        start = _exact_int(row['start'], 'FDE start')
        end = _exact_int(row['end'], 'FDE end')
        require(end >= start, f'inverted FDE extent at {hx(start)}')
        if 'bytes' in row:
            require(type(row['bytes']) is int
                    and row['bytes'] == end - start,
                    f'FDE byte count disagrees at {hx(start)}')
        if end == start:
            continue  # zero-length FDEs name no body
        require(start not in out, f'duplicate FDE body at {hx(start)}')
        out[start] = {"start": start, "end": end, "bytes": end - start}
    return out


def _cell(rel_map: dict, data: bytes, va: int):
    entry = rel_map.get(va)
    if entry is not None:
        require(entry["type"] == _R_RELATIVE,
                f'cell {hx(va)} carries a non-RELATIVE relocation')
        return "RELATIVE", entry["addend"]
    return "raw", struct.unpack("<Q", read(data, va, 8))[0]


def cell(rel: dict, data: bytes, va: int):
    _exact_int(va, 'cell address')
    require(va % 8 == 0, f'unaligned vtable cell {hx(va)}')
    return _cell(_rel_map(rel), data, va)


def _is_header(rel_map: dict, data: bytes, fdes: dict, va: int) -> bool:
    try:
        k0, v0 = _cell(rel_map, data, va)
        k1, v1 = _cell(rel_map, data, va + 8)
        k2, v2 = _cell(rel_map, data, va + 0x10)
    except ValueError:
        return False
    return (k0 == "RELATIVE" and v0 in fdes and k1 == "raw"
            and k2 == "raw" and 0 < v1 <= 0x100000
            and v2 in _ALIGNMENTS)


def is_header(rel: dict, data: bytes, fdes: dict, va: int) -> bool:
    _exact_int(va, 'header address')
    require(va % 8 == 0, f'unaligned header address {hx(va)}')
    return _is_header(_rel_map(rel), data, _fde_map(fdes), va)


def _data_rel_ro(data: bytes) -> dict:
    sec = _only_section(data, ".data.rel.ro")
    require(sec['type'] == _SHT_PROGBITS
            and sec['flags'] & (_SHF_WRITE | _SHF_ALLOC)
            == (_SHF_WRITE | _SHF_ALLOC)
            and sec['address'] % 8 == 0 and sec['size'] % 8 == 0,
            '.data.rel.ro is not writable allocated PROGBITS of whole cells')
    return sec


def header_bases(rel: dict, data: bytes, fdes: dict) -> list:
    sec = _data_rel_ro(data)
    rel_map = _rel_map(rel)
    _fde_map(fdes)
    return [va for va in range(sec["address"],
                               sec["address"] + sec["size"] - 0x10, 8)
            if _is_header(rel_map, data, fdes, va)]


def _bases(rel, data, fdes, bases, bset, base):
    _rel_map(rel)
    _fde_map(fdes)
    require(type(bases) is list and type(bset) is set,
            'header bases are not a list/set pair')
    for va in bases:
        _exact_int(va, 'header base')
        require(va % 8 == 0, f'unaligned header base {hx(va)}')
    require(bases == sorted(set(bases)) and bset == set(bases),
            'header bases are not the sorted unique base set')
    _exact_int(base, 'vtable base')
    require(base in bset, f'vtable base {hx(base)} is not a header base')
    return _data_rel_ro(data)


def extent_of(rel: dict, data: bytes, fdes: dict, bases: list,
              bset: set, base: int) -> int:
    sec = _bases(rel, data, fdes, bases, bset, base)
    limit = min([b for b in bases if b > base]
                + [sec['address'] + sec['size']])
    require(sec['address'] <= base < sec['address'] + sec['size'],
            f'vtable base {hx(base)} is outside .data.rel.ro')
    ext = 0x18
    while base + ext < limit:
        entry = rel["map"].get(base + ext)
        if entry is None:
            break
        if entry["type"] == _R_RELATIVE and entry["addend"] in fdes:
            ext += 8
            continue
        if entry["type"] == _R_RELATIVE and entry["addend"] in bset:
            ext += 8
            continue
        break
    return ext


def slots_of(rel: dict, data: bytes, base: int, extent: int) -> list:
    _exact_int(base, 'vtable base')
    require(base % 8 == 0, f'unaligned vtable base {hx(base)}')
    _exact_int(extent, 'vtable extent', 0x18)
    require(extent % 8 == 0, 'vtable extent is not whole cells')
    rel_map = _rel_map(rel)
    out = []
    for off in range(0x18, extent, 8):
        kind, val = _cell(rel_map, data, base + off)
        out.append({"offset": hx(off),
                    "target": hx(val) if kind == "RELATIVE"
                    else None})
    return out


def type_id_const(data: bytes, body: int) -> str:
    """The +0x38 slot body is 14 bytes:
    mov rax,rdi ; movups xmm0,[rip+disp] ; movups [rdi],xmm0 ; ret
    It writes the concrete type's 16-byte constant through rdi."""
    _exact_int(body, 'type-id body')
    raw = read(data, body, 14)
    require(raw[0:3] == b"\x48\x89\xf8" and raw[3:6] == b"\x0f\x10\x05"
            and raw[10:13] == b"\x0f\x11\x07" and raw[13] == 0xC3,
            f"type-id body shape changed at {hx(body)}")
    disp = struct.unpack_from("<i", raw, 6)[0]
    src = body + 10 + disp
    const = read(data, src, 16)
    require(any(const), f"type-id constant is all zero at {hx(body)}")
    return const.hex()


def description_string_va(data: bytes, body: int) -> int:
    """The +0x40 slot body is 13 bytes:
    lea rax,[rip+disp] ; mov edx,0x28 ; ret  (a &'static str)."""
    _exact_int(body, 'description body')
    raw = read(data, body, 13)
    require(raw[0:3] == b"\x48\x8d\x05" and raw[7:12]
            == b"\xba\x28\x00\x00\x00" and raw[12] == 0xC3,
            f"description body shape changed at {hx(body)}")
    disp = struct.unpack_from("<i", raw, 3)[0]
    src = body + 7 + disp
    require(read(data, src, len(DESCRIPTION_TEXT)) == DESCRIPTION_TEXT,
            f"description string changed at {hx(body)}")
    return src


def field_accessor_target(data: bytes, body: int,
                          vtable: int = IO_VTABLE) -> int:
    """The field-accessor body is the 12-byte pair-return shape
    lea rax,[rdi+0x38]; lea rdx,[io vtable]; ret, read whole: the
    second lea must name the given io vtable copy, not merely start
    like one."""
    _exact_int(body, 'field accessor body')
    _exact_int(vtable, 'io vtable')
    raw = read(data, body, 12)
    require(raw[0:4] == b"\x48\x8d\x47\x38" and raw[4:7] == b"\x48\x8d\x15"
            and raw[11] == 0xC3,
            f"field accessor shape changed at {hx(body)}")
    target = body + 11 + struct.unpack_from("<i", raw, 7)[0]
    require(target == vtable,
            f"field accessor returns {hx(target) if target >= 0 else target}, "
            f"not the io vtable {hx(vtable)}")
    return target


def pair_return_target(data: bytes, body: int) -> int:
    """The 11-byte body mov rax,rdi; lea rdx,[vtable]; ret."""
    raw = read(data, body, 11)
    require(raw[0:6] == b"\x48\x89\xf8\x48\x8d\x15" and raw[10] == 0xC3,
            f"pair return shape changed at {hx(body)}")
    return body + 10 + struct.unpack_from("<i", raw, 6)[0]


# The two enum-accessor bodies with their two rip-relative lea
# displacements removed: 67 bytes (native-tls enum, which also sends
# words >= 0x8000000000000002 to None) and 52 bytes (ssl::Error).
_ACCESSOR_TAIL = ("48ba01000000000000804839d1750f31c0c34883c008488d15",
                  "c3488d15", "c3")
_ACCESSOR_HEADS = {
    67: "488b0f48ba02000000000000804839d1731a4889f84889ca48f7da7012",
    52: "4889f8488b0f4889ca48f7da7012",
}


def enum_accessor_targets(data: bytes, body: int, size: int) -> tuple:
    """(io vtable, ErrorStack vtable) returned by one source/cause body."""
    require(size in _ACCESSOR_HEADS,
            f"enum accessor size changed at {hx(body)}")
    raw = read(data, body, size)
    first = size - 13  # displacement of the io lea
    second = size - 5  # displacement of the ErrorStack lea
    require((raw[:first].hex(), raw[first + 4:second].hex(),
             raw[second + 4:].hex())
            == (_ACCESSOR_HEADS[size] + _ACCESSOR_TAIL[0],
                *_ACCESSOR_TAIL[1:]),
            f"enum accessor shape changed at {hx(body)}")
    return tuple(body + at + 4 + struct.unpack_from("<i", raw, at)[0]
                 for at in (first, second))


def require_lea(data: bytes, site: int, reg: bytes, target: int) -> None:
    """The 7-byte lea reg,[rip+disp] at `site` names `target`."""
    raw = read(data, site, 7)
    require(raw[:3] == reg
            and site + 7 + struct.unpack_from("<i", raw, 3)[0] == target,
            f"no lea of {hx(target)} at {hx(site)}")


def require_io_vtable(rel: dict, data: bytes, bset: set, va: int) -> None:
    require(va in bset and cell(rel, data, va + 8) == ("raw", 8)
            and cell(rel, data, va + 0x10) == ("raw", 8)
            and cell(rel, data, va + 0x18) == ("RELATIVE", IO_DEBUG_STUB),
            f"{hx(va)} is not an io-error vtable")


def pair_sites(rel, data, fdes, bset, body, entry) -> tuple:
    """Check each census site: inside the body, loading the io vtable
    into rax and storing it with the pinned mov."""
    vtable, store, sites = entry
    require(body in fdes and sites == sorted(set(sites))
            and all(body <= site < fdes[body]["end"] for site in sites),
            f"pair body/sites changed at {hx(body)}")
    require_io_vtable(rel, data, bset, vtable)
    mov = bytes.fromhex(store)
    for site in sites:
        require_lea(data, site, b"\x48\x8d\x05", vtable)
        require(read(data, site + 7, len(mov)) == mov,
                f"vtable store changed at {hx(site)}")
    return hx(vtable), [hx(s) for s in sites]


def body_bytes(fdes: dict, va: int):
    _exact_int(va, 'body address')
    _fde_map(fdes)
    f = fdes.get(va)
    return f["bytes"] if f else None


def parent_record(rel, data, fdes, bases, bset, base):
    _bases(rel, data, fdes, bases, bset, base)
    require(is_header(rel, data, fdes, base),
            f'vtable base {hx(base)} is not a parent header')
    _, drop = cell(rel, data, base)
    _, size = cell(rel, data, base + 8)
    _, align = cell(rel, data, base + 0x10)
    extent = extent_of(rel, data, fdes, bases, bset, base)
    require(extent >= 0x58,
            f'parent vtable at {hx(base)} ends before its 0x50 slot')
    slots = {}
    by_off = {}
    for s in slots_of(rel, data, base, extent):
        by_off[strict_int(s["offset"], 16)] = s["target"]
    for off in _SLOT_OFFSETS:
        tgt = by_off.get(off)
        require(tgt is not None,
                f'parent slot {hx(off)} at {hx(base)} is not RELATIVE')
        target = strict_int(tgt, 16)
        require(target in (bset if off == 0x28 else fdes),
                f'parent slot {hx(off)} at {hx(base)} names no '
                f'{"sibling vtable" if off == 0x28 else "body"}')
        rec = {"target": tgt}
        if tgt is not None:
            rec["body_bytes"] = body_bytes(fdes, target)
        slots[hx(off)] = rec
    return {"vtable": hx(base), "drop": hx(drop),
            "drop_body_bytes": body_bytes(fdes, drop),
            "self_size": size, "self_align": align,
            "extent": hx(extent), "slots": slots,
            "slot_targets": by_off}


def analyze(data: bytes) -> dict:
    require(type(data) is bytes, "binary is not exact bytes")
    require(hashlib.sha256(data).hexdigest() == SHA256,
            "binary digest is not the pinned node115 distribution")
    require(len(data) == SIZE, "binary size changed")
    rel = relocations(data)
    fdes = body_map(data)
    bases = header_bases(rel, data, fdes)
    bset = set(bases)

    layout = [
        {"offset": "0x18", "role": "Debug::fmt of the concrete type"},
        {"offset": "0x20", "role": "Display::fmt of the concrete type"},
        {"offset": "0x28",
         "role": "upcast cell: points at the Display-only sibling "
                 "vtable at base-0x20"},
        {"offset": "0x30",
         "role": "Error::source - returns (data, vtable) pair or None"},
        {"offset": "0x38",
         "role": "hidden type_id slot - writes the concrete type's "
                 "16-byte TypeId constant through the out pointer"},
        {"offset": "0x40",
         "role": "deprecated Error::description - every parent uses "
                 "the default body returning the deprecation string"},
        {"offset": "0x48",
         "role": "deprecated Error::cause - same body logic as "
                 "source for these types"},
        {"offset": "0x50",
         "role": "Error::provide - default no-op (1-byte ret) for "
                 "every parent here"},
    ]

    enum_parents = []
    family_consts = {}
    for base in sorted(ENUM_IDENTITIES):
        name, basis = ENUM_IDENTITIES[base]
        rec = parent_record(rel, data, fdes, bases, bset, base)
        by_off = rec.pop("slot_targets")
        require(strict_int(by_off[0x28], 16) == base - 0x20,
                f"sibling rule broken at {hx(base)}")
        tid_body = strict_int(by_off[0x38], 16)
        const = type_id_const(data, tid_body)
        family = ("ssl" if name.startswith("openssl::ssl")
                  else "native-tls")
        if family in family_consts:
            require(family_consts[family] == const,
                    "type-id constant must be a per-type value: "
                    "equal for every vtable of one concrete type")
        else:
            require(const not in family_consts.values(),
                    "type-id constants must differ across types")
            family_consts[family] = const
        desc_va = description_string_va(data, strict_int(by_off[0x40], 16))
        rec["slots"]["0x38"]["type_id_const"] = const
        rec["slots"]["0x40"]["string_va"] = hx(desc_va)
        for off, want in sorted(ENUM_RETURNS[base].items()):
            acc = strict_int(by_off[off], 16)
            require(enum_accessor_targets(data, acc, body_bytes(fdes, acc))
                    == want, f"enum accessor returns changed at {hx(acc)}")
            io, stack = want
            require_io_vtable(rel, data, bset, io)
            require(stack in bset
                    and cell(rel, data, stack + 8) == ("raw", 24)
                    and cell(rel, data, stack + 0x20)
                    == ("RELATIVE", ERRORSTACK_DISPLAY),
                    f"{hx(stack)} is not an ErrorStack vtable")
            rec["slots"][hx(off)]["returns"] = {
                "io_vtable": hx(io), "error_stack_vtable": hx(stack)}
        rec["source_body"] = by_off[0x30]
        rec["cause_body"] = by_off[0x48]
        rec["source_cause_same_body"] = by_off[0x30] == by_off[0x48]
        rec["identity"] = name
        rec["identity_basis"] = basis
        enum_parents.append(rec)

    # The ErrorStack vtable the small-word accessor arm returns.
    es = parent_record(rel, data, fdes, bases, bset, ERRORSTACK_VTABLE)
    es_by = es.pop("slot_targets")
    require(strict_int(es_by[0x30], 16) == NONE_BODY
            and strict_int(es_by[0x48], 16) == NONE_BODY,
            "ErrorStack must be a leaf error (source/cause = None)")
    es["identity"] = "openssl::error::ErrorStack"
    es["identity_basis"] = (
        "24-byte Vec Self; Debug body writes 'ErrorStack(' and "
        "Display body writes 'OpenSSL error' / ', '; source and "
        "cause are the shared 3-byte None body")

    require(cell(rel, data, ANYHOW_DEBUG_SLOT)
            == ("RELATIVE", ANYHOW_DEBUG_BODY),
            "field-parent Debug .got cell changed")
    for site, location, suffix, line in ANYHOW_LOCATIONS:
        raw = read(data, site, 3)
        require(ANYHOW_DEBUG_BODY <= site < fdes[ANYHOW_DEBUG_BODY]["end"]
                and raw in (b"\x4c\x8d\x0d", b"\x48\x8d\x15"),
                f"anyhow Location load changed at {hx(site)}")
        require_lea(data, site, raw, location)
        name = cell(rel, data, location)
        length = cell(rel, data, location + 8)[1]
        require(name[0] == "RELATIVE"
                and read(data, name[1], length).endswith(suffix)
                and struct.unpack("<I", read(data, location + 16, 4))[0]
                == line, f"anyhow Location changed at {hx(location)}")

    field_parents = []
    xrefs = []
    for base in FIELD_PARENTS:
        rec = parent_record(rel, data, fdes, bases, bset, base)
        by_off = rec.pop("slot_targets")
        extent = strict_int(rec["extent"], 16)
        require((extent - 0x58) % 0x30 == 0,
                f"group stride broken at {hx(base)}")
        groups = (extent - 0x58) // 0x30
        require(strict_int(by_off[0x28], 16) == base - 0x20,
                f"sibling rule broken at {hx(base)}")
        type_id_const(data, strict_int(by_off[0x38], 16))
        description_string_va(data, strict_int(by_off[0x40], 16))
        debug = strict_int(by_off[0x18], 16)
        stub = read(data, debug, 6)
        require(stub[:2] == b"\xff\x25" and debug + 6
                + struct.unpack_from("<i", stub, 2)[0] == ANYHOW_DEBUG_SLOT,
                f"Debug slot of {hx(base)} is not the anyhow stub")
        own_group = None
        for index in range(groups):
            start = 0x58 + index * 0x30
            bodies = [strict_int(by_off[start + 8 * i], 16) for i in range(6)]
            sizes = [body_bytes(fdes, b) for b in bodies]
            require(sizes[1:4] == [12, 11, 33] and sizes[5] == 3
                    and 62 <= sizes[0] <= 183 and 72 <= sizes[4] <= 141,
                    f"group {index} shape changed at {hx(base)}")
            if pair_return_target(data, bodies[2]) == base:
                require(own_group is None,
                        f"two groups return {hx(base)}")
                own_group = index
                require(XREF_SITES[base] == bodies[2] + 3,
                        f"xref site changed for {hx(base)}")
        require(own_group is not None, f"no group returns {hx(base)}")
        xrefs.append({"vtable": hx(base), "site": hx(XREF_SITES[base]),
                      "inside_body": hx(XREF_SITES[base] - 3),
                      "group": own_group,
                      "note": "pair-return body of this group; the only "
                              "rip-relative reference to the vtable"})
        slot = FIELD_ACCESSOR_SLOT[base]
        acc = by_off[slot]
        require(acc is not None, f"field accessor missing {hx(base)}")
        require((slot - 0x60) % 0x30 == 0,
                f"field accessor slot is not a group accessor {hx(base)}")
        box = pair_return_target(data, strict_int(by_off[slot + 8], 16))
        require(box == FIELD_GROUP_BOX[base] and box != base
                and box in bset
                and cell(rel, data, box + 8) == ("raw", FIELD_OFFSET + 8),
                f"io box vtable changed for {hx(base)}")
        returns = field_accessor_target(data, strict_int(acc, 16),
                                        FIELD_ACCESSOR_VTABLE[base])
        require_io_vtable(rel, data, bset, returns)
        rec["groups"] = groups
        rec["field_accessor"] = {
            "slot_offset": hx(slot), "body": acc,
            "body_bytes": body_bytes(fdes, strict_int(acc, 16)),
            "field_offset": hx(FIELD_OFFSET),
            "returns_vtable": hx(returns),
            "group": (slot - 0x60) // 0x30,
            "group_pair_return_vtable": hx(box)}
        rec["identity"] = (
            "one instance of the vendored anyhow error box (see "
            "big_trait_layout); its payload type is not named here")
        field_parents.append(rec)

    big_trait = {
        "prefix": "the std::error::Error vtable layout above "
                  "(offsets 0x18..0x50)",
        "groups_start": "0x58",
        "group_stride": "0x30",
        "group_slots": [
            "62-183 byte worker body (drop glue)",
            "field accessor: returns (self+0x38, per-group vtable)",
            "pair return: returns (self, per-group sibling vtable)",
            "33-byte keyed lookup: compares a 16-byte key against "
            "a per-group constant; returns self+0x38 on equality, "
            "null otherwise",
            "72-141 byte worker body (drop glue)",
            "3-byte body returning 0",
        ],
        "instances": [{"vtable": r["vtable"], "self_size":
                       r["self_size"], "groups": r["groups"]}
                      for r in field_parents],
        "debug_display": "delegation shims: load Self's first "
                         "word, call through [word+8], then tail-"
                         "dispatch on the third argument's vtable - "
                         "the wrappers forward their Error "
                         "formatting to an inner object; the Debug "
                         "slot jumps to 0x14566a0, which loads the "
                         "anyhow fmt.rs:54 and error.rs:939 Locations",
    }

    stores = []
    for body, entry in sorted(STORE_BODIES.items()):
        vtable, sites = pair_sites(rel, data, fdes, bset, body, entry)
        stores.append({
            "body": hx(body), "body_bytes": body_bytes(fdes, body),
            "sites": sites, "io_vtable": vtable,
            "pattern":
                "fills a failed result at the out pointer: 1 at +0, "
                "the message (ptr, len) at +0x8, the boxed io error at "
                "+0x18 and its vtable at +0x20; no previous pair is "
                "freed"
                if body == RESULT_STORE_BODY else
                "boxes the io error passed in rsi (8-byte allocation), "
                "drops and frees the pair already held at rdi when it "
                "is non-null, then writes data at +0 and the vtable at "
                "+0x8 with two 8-byte moves; the second site is the "
                "same write on the unwind path"})
    clones = []
    for body, entry in sorted(CLONE_BODIES.items()):
        vtable, sites = pair_sites(rel, data, fdes, bset, body, entry)
        clones.append({
            "body": hx(body), "body_bytes": body_bytes(fdes, body),
            "sites": sites, "io_vtable": vtable,
            "pattern": "copies the byte string (rsi, rdx) into a new "
                       "allocation, boxes the io error passed in rcx, "
                       "and writes string ptr, len, boxed error and "
                       "vtable at +0, +0x8, +0x10, +0x18 of the out "
                       "pointer in rdi; no existing pair is cloned"})

    for va, want in (P2_DEBUG_STRINGS + P5_DEBUG_STRINGS
                     + P1_DISPLAY_STRINGS
                     + ERRORSTACK_DEBUG_STRINGS
                     + ERRORSTACK_DISPLAY_STRINGS):
        require(read(data, va, len(want)) == want,
                f"evidence string moved at {hx(va)}")

    return {
        "packet": PACKET.as_posix(),
        "binary": {"path": TARGET.as_posix(), "size": SIZE,
                   "sha256": SHA256},
        "error_vtable_layout": layout,
        "description_text": DESCRIPTION_TEXT.decode(),
        "enum_parents": enum_parents,
        "error_stack_vtable": es,
        "field_parents": field_parents,
        "big_trait_layout": big_trait,
        "store_bodies": stores,
        "clone_bodies": clones,
        "xref_evidence": xrefs,
        "boundary": BOUNDARY,
    }


def canonical(payload: dict) -> str:
    """The record spelling: exact JSON values only, so NaN/Infinity, a
    float standing in for a count, a tuple or a non-string key can
    never be written as if the census had measured them."""
    def check(value):
        if type(value) is dict:
            require(all(type(key) is str for key in value),
                    'record key is not a string')
            for item in value.values():
                check(item)
        elif type(value) is list:
            for item in value:
                check(item)
        else:
            require(type(value) in (str, int, bool) or value is None,
                    f'record value is not exact JSON: {value!r}')
    require(type(payload) is dict, 'record is not an object')
    check(payload)
    return json.dumps(payload, indent=1, sort_keys=True,
                      allow_nan=False) + "\n"


def main(argv):
    if len(argv) != 2 or argv[1] not in ("generate", "check"):
        print(__doc__)
        return 2
    data = TARGET.read_bytes()
    payload = analyze(data)
    out = PACKET / "records.json"
    if argv[1] == "generate":
        out.write_text(canonical(payload))
        print(f"wrote {out}")
    else:
        require(out.read_text() == canonical(payload),
                "records.json differs from the binary-derived "
                "payload")
        print("records.json matches the binary-derived payload")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
