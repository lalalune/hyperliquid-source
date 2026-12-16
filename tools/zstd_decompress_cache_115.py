"""Python model of node #115's cached ZSTD decompress context
(rocksdb::CompressionContextCache::GetCachedZSTDUncompressData).

RE-001 work item; see research/work-items/RE-001-zstd-decompress-cache-115/
for the evidence packet. The model reproduces the binary behaviour
exactly as the excerpts show it; nothing here is an implementation
claim about the upstream reconstruction.

Layout
------
Table T (16 bytes, function-local static at 0x6508900, built once by
the getter 0x61c2120 via the static init 0x61c20d0 and the table ctor
0x61c1f30):
  T+0x0: entries pointer (array base; count stored at base-8)
  T+0x8: shift (dword)
Array: operator new[](count * 64 + 8); [count:8][entries: count * 64].
Each 64-byte entry: +0x0 object pointer (null until claimed),
+0x8 marker (-1 while the slot owns its object), +0x10 claim word
(the entry address itself while unclaimed, 0 once claimed).

Claim (0x61c1e10): pick the shard by CPUID (0x60d5cd0) or, when the
picker returns -1, by advancing the per-thread LCG seed (0x61c4080)
once; entry = base + index * 64; lock cmpxchg(entry+0x10,
expect=entry, new=0). First claimer wins the shared slot (lazy
ZSTD_createDCtx into the slot when empty); every later claimer of
the same slot gets a fresh private DCtx with index -1.

Create (0x628c0b0, ZSTD_createDCtx): malloc(0x176f8) + field init +
CPU feature probe. Free (0x628c1e0, ZSTD_freeDCtx) is by contract.
Teardown (0x61c1d60, __cxa_atexit): free owned slot objects, delete[]
the array, delete the 16-byte table.
"""

# ---------------------------------------------------------------------------
# Constants pinned by the excerpts.
# ---------------------------------------------------------------------------

ENTRY_SIZE = 0x40
TABLE_ALLOC_OVERHEAD = 0x8
DCTX_SIZE = 0x176F8
MARKER_OWNED = -1
KIND_ZSTD = 7
FACTORY_VTABLE = 0x64D7438 + 0x10
SEED_MULTIPLIER = 0x41A7
SEED_MODULUS = 0x7FFFFFFF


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
        if not -(1 << 512) <= value <= (1 << 512):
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


def _exact_secs_any(secs, label="sections"):
    if type(secs) is dict:
        rows = list(secs.values())
        for key in secs:
            _exact_str(key, label + " key")
    elif type(secs) is list:
        rows = secs
    else:
        raise ValueError("%s must be an exact list or dict" % label)
    if not rows:
        raise ValueError("%s must be nonempty" % label)
    for sec in rows:
        _exact_dict(sec, label + " entry")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec.get(field), label + " " + field)
        _exact_str(sec.get("name"), label + " name")
    return secs


def _exact_segs(segs):
    _exact_list(segs, "segments")
    if not segs:
        raise ValueError("segments must be nonempty")
    for seg in segs:
        _exact_tuple(seg, "segment", 3)
        for value in seg:
            _exact_int(value, "segment field")
    return segs


def _exact_obj(value, label):
    if type(value) in (str, bytes, bytearray, int, float, bool, list,
                       tuple, dict, set, frozenset, type(None)):
        raise ValueError("%s must be an exact object" % label)
    return value


def _exact_schedule(schedule):
    if schedule is None:
        return schedule
    if type(schedule) not in (list, tuple):
        raise ValueError("schedule must be an exact list or tuple")
    for entry in schedule:
        if entry is not None:
            _exact_int(entry, "schedule entry")
    return schedule


def _exact_feat(feat):
    _exact_dict(feat, "features")
    for key, value in feat.items():
        _exact_str(key, "feature name")
        _exact_bool(value, "feature " + key)
    return feat


def _exact_params(parameters):
    _exact_dict(parameters, "parameters")
    if not parameters:
        raise ValueError("parameters must be nonempty")
    for key, value in parameters.items():
        _exact_str(key, "parameter name")
        _exact_int(value, "parameter " + key, 1 << 128, -(1 << 128))
    return parameters


def _exact_int_dict(value, label):
    _exact_dict(value, label)
    for key, item in value.items():
        _exact_int(key, label + " key", 1 << 128, -(1 << 128))
        _exact_int(item, label + " value", 1 << 128, -(1 << 128))
    return value



def _exact_tables():
    _exact_int(DCTX_SIZE, "dctx size", 1 << 512, -(1 << 512))
    _exact_int(ENTRY_SIZE, "entry size", 1 << 512, -(1 << 512))
    _exact_int(FACTORY_VTABLE, "factory vtable", 1 << 512, -(1 << 512))
    _exact_int(KIND_ZSTD, "kind zstd", 1 << 512, -(1 << 512))
    _exact_int(MARKER_OWNED, "marker owned", 1 << 512, -(1 << 512))
    _exact_int(SEED_MODULUS, "seed modulus", 1 << 512, -(1 << 512))
    _exact_int(SEED_MULTIPLIER, "seed multiplier", 1 << 512, -(1 << 512))
    _exact_int(TABLE_ALLOC_OVERHEAD, "table alloc overhead", 1 << 512, -(1 << 512))

def _dword(value):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    # CPUID registers, the seed word and the shift field are
    # dwords, read exactly: bool/float spellings never alias.
    if type(value) is not int:
        raise ValueError("dword field must be an exact integer")
    return value & 0xFFFFFFFF


def _qword(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & ((1 << 64) - 1)


def _s32(value):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    value = _dword(value)
    if isinstance(value, int) and value >= 1 << 31:
        return value - (1 << 32)
    return value


def mersenne_step(seed):
    """One 0x41a7 multiply mod (2**31 - 1), exactly as the binary does it.

    v = seed * 0x41a7; folded = (v & 0x7fffffff) + (v >> 31); when the
    32-bit sum overflows into bit 31, subtract 0x7fffffff once (the
    cmovs after the add, whose flags come from the add because lea
    does not touch flags). The result is the true modulus except that
    a true 0 is represented as 0x7fffffff. Same step as open PR #3613.
    """
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
    v = _dword(seed) * 0x41A7
    folded = (v & 0x7FFFFFFF) + (v >> 31)
    folded &= 0xFFFFFFFF
    if folded & 0x80000000:
        folded = (folded - 0x7FFFFFFF) & 0xFFFFFFFF
    return folded


def cpuid_picker(max_leaf, leaf1_ebx):
    """0x60d5cd0: cpuid leaf 0; -1 when no leaf 1 exists, else EBX>>24."""
    _exact_int(max_leaf, "max_leaf", 1 << 512, -(1 << 512))
    if _dword(max_leaf) == 0:
        return -1
    return (_dword(leaf1_ebx) >> 24) & 0xFF


# ---------------------------------------------------------------------------
# Table construction (0x61c1f30).
# ---------------------------------------------------------------------------

def table_params(ncpu):
    """(shift, count, alloc_bytes) for the shard table.

    ncpu <= 8: shift 3, count 8, alloc 0x208. Otherwise the smallest
    e >= 4 with (1 << e) >= ncpu. ValueError marks a nonterminating
    native shift loop, before the allocation is reached.
    """
    _exact_int(ncpu, "ncpu", 1 << 512, -(1 << 512))
    # hardware_concurrency returns eax. Both comparisons use signed
    # dwords (0x61c1f54 and 0x61c1f6b). The shift masks cl to five bits.
    ncpu = _s32(ncpu)
    if ncpu > 1 << 30:
        raise ValueError("no terminating signed dword shard shift")
    if ncpu <= 8:
        shift, count = 3, 8
    else:
        shift = 4
        while (1 << shift) < ncpu:
            shift += 1
        count = 1 << shift
    return shift, count, count * ENTRY_SIZE + TABLE_ALLOC_OVERHEAD


class Entry:
    """One 64-byte shard entry; `claim` is this entry while unclaimed."""

    __slots__ = ("obj", "marker", "claim")

    def __init__(self):
        self.obj = None
        self.marker = MARKER_OWNED
        self.claim = self


class Table:
    """The shard table T: entries + shift."""

    def __init__(self, ncpu):
        _exact_int(ncpu, "ncpu", 1 << 512, -(1 << 512))
        self.shift, self.count, self.alloc_bytes = table_params(ncpu)
        self.entries = [Entry() for _ in range(self.count)]
        self.alive = True

    @property
    def mask(self):
        return (1 << self.shift) - 1


def build_table(ncpu):
    """0x61c1f30: allocate and initialise the shard table."""
    _exact_int(ncpu, "ncpu", 1 << 512, -(1 << 512))
    _exact_tables()
    return Table(ncpu)


# ---------------------------------------------------------------------------
# Claim (0x61c1e10) and the per-thread seed (0x61c4080).
# ---------------------------------------------------------------------------

class SeedState:
    """Per-thread LCG seed cell; None means "not yet seeded". """

    def __init__(self, seed=None):
        if seed is not None:
            _exact_int(seed, "seed", 1 << 512, -(1 << 512))
        self.seed = None if seed is None else _dword(seed)

    def advance(self):
        """Advance once by *0x41a7 mod 0x7fffffff and store it back."""
        self.seed = mersenne_step(self.seed)
        return self.seed


def pick_index(cpu, seed_state, shift):
    """Shard index: CPUID value masked, or the advanced seed masked."""
    _exact_int(cpu, "cpu", 1 << 512, -(1 << 512))
    _exact_obj(seed_state, "seed_state")
    _exact_int(shift, "shift", 1 << 512, -(1 << 512))
    # Shift is the dword at T+0x8; the cpu result is a signed
    # 32-bit value (-1 selects the seed fallback).
    mask = (1 << (_dword(shift) & 31)) - 1
    cpu = _s32(cpu)
    if cpu >= 0:
        return cpu & mask
    return seed_state.advance() & mask


def claim(table, cpu, seed_state, create):
    """0x61c1e10 GetCachedZSTDUncompressData.

    `create` is the DCtx factory (0x628c0b0). Returns (obj, index):
    the shared slot object with its index, or a fresh private object
    with index -1 when the slot was already claimed. The out pair
    starts as (None, -1), exactly as the binary initialises it.
    """
    _exact_obj(table, "table")
    _exact_int(cpu, "cpu", 1 << 512, -(1 << 512))
    _exact_obj(seed_state, "seed_state")
    if type(create) is bool or type(create) is float or (isinstance(create, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(create) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("create must be exact")
    _exact_tables()
    out_obj, out_index = None, -1
    index = pick_index(cpu, seed_state, table.shift)
    entry = table.entries[index]
    if entry.claim is entry:
        # lock cmpxchg(entry+0x10, expect=entry, new=0) succeeded.
        entry.claim = None
        if entry.obj is None:
            entry.obj = create()
            entry.marker = MARKER_OWNED
        out_obj, out_index = entry.obj, index
    else:
        # Contended: the slot is already claimed. A fresh private
        # DCtx goes to the caller, never into the slot.
        if out_obj is None:
            out_obj, out_index = create(), -1
    return out_obj, out_index


# ---------------------------------------------------------------------------
# DCtx create (0x628c0b0, ZSTD_createDCtx).
# ---------------------------------------------------------------------------

def cpu_feature_flag(max_leaf, leaf7_ebx):
    """+0x75e4: 0 when max leaf <= 6; else 1 iff leaf-7 EBX has both
    bits 3 and 8 set (BMI1 + BMI2), else 0."""
    _exact_int(max_leaf, "max_leaf", 1 << 512, -(1 << 512))
    # 0x628c171 uses ja after comparing eax with six.
    if _dword(max_leaf) <= 6:
        return 0
    return 1 if (_dword(leaf7_ebx) & 0x108) == 0x108 else 0


def create_dctx(max_leaf, leaf7_ebx):
    """0x628c0b0: malloc(0x176f8) plus the pinned field initialisation.

    Returns the field map (offset -> value) of the fresh context;
    every other byte is untouched malloc memory, as in the binary.
    """
    _exact_int(max_leaf, "max_leaf", 1 << 512, -(1 << 512))
    fields = {
        0x75C0: 0, 0x75D8: 0, 0x74D8: 0, 0x75FC: 0,
        0x7620: 0, 0x7628: 0, 0x7648: 0, 0x761C: 0,
        0x7668: 0, 0x7670: 0, 0x767C: 0, 0x176E8: 0,
        0x75E0: 1, 0x75B0: 0, 0x75E8: 0, 0x7608: 0,
        0x7638: 0x8000001, 0x7680: 0, 0x7598: 0,
        0x7610: 0, 0x7614: 0,
        0x75E4: cpu_feature_flag(max_leaf, leaf7_ebx),
    }
    return {"size": DCTX_SIZE, "fields": fields}


# ---------------------------------------------------------------------------
# Teardown (0x61c1d60) and the kind-7 holder factory (0x61c1ce0).
# ---------------------------------------------------------------------------

def teardown(table, free):
    """0x61c1d60: free each owned slot object (marker == -1), then
    delete[] the array and delete the 16-byte table. Returns the
    list of freed objects, in the binary's last-to-first order."""
    if table is not None:
        _exact_obj(table, "table")
    if type(free) is bool or type(free) is float or (isinstance(free, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(free) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("free must be exact")
    freed = []
    if table is None or not table.alive:
        return freed
    for entry in reversed(table.entries):
        if entry.obj is not None and entry.marker == MARKER_OWNED:
            free(entry.obj)
            freed.append(entry.obj)
    table.entries = []
    table.alive = False
    return freed


def make_holder(kind, arg_a, arg_b, create):
    """0x61c1ce0: the kind-7 holder factory. Any kind other than 7
    returns None; kind 7 builds the 0x38-byte object with a fresh
    DCtx at +0x18."""
    _exact_int(kind, "kind", 1 << 512, -(1 << 512))
    if type(create) is bool or type(create) is float or (isinstance(create, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(create) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("create must be exact")
    # Kind is one byte; field_c is the dword at +0xc and
    # field_10 the qword at +0x10. A non-7 kind byte returns
    # None with arg_a/arg_b unread; malformed spellings refuse.
    if type(kind) is not int:
        raise ValueError("kind must be an exact integer")
    if kind & 0xFF != KIND_ZSTD:
        return None
    return {
        "size": 0x38,
        "vtable": FACTORY_VTABLE,
        "kind_byte": KIND_ZSTD,
        "field_c": _dword(arg_a),
        "field_10": _qword(arg_b, "field +0x10"),
        "dctx": create(),
        "field_20": 0,
        "field_28": 0,
    }


# ---------------------------------------------------------------------------
# Static getter (0x61c2120 + 0x61c20d0): build once, return the table.
# ---------------------------------------------------------------------------

class Cache:
    """The function-local static: built once, torn down at exit."""

    def __init__(self):
        self.table = None
        self.built = False

    def get(self, ncpu):
        _exact_tables()
        if not self.built:
            self.table = build_table(ncpu)
            self.built = True
        return self.table
