"""Python model of RE-001 StatisticsImpl shard record (node #115).

Models the behaviour pinned by research/work-items/
RE-001-statistics-shard-record-115/ from the digest-verified work
binary (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
StatisticsImpl records tickers and histograms into a per-CPU sharded
store. The shard is picked by a CPUID logical-processor count
(0x60d5cd0); when CPUID is unavailable the per-thread LCG seed
(0x61c4080) is advanced instead. The ticker slot 0xb0 (0x606fba0)
and the histogram slots 0xd0/0xd8 (0x606ffd0/0x606fef0) are the
StatisticsImpl vtable methods; the histogram record reaches the
per-shard HistogramImpl record through its vtable slot 0x20, the
record thunk 0x606b1c0.

The _Hash_bytes / ThreadSeed / mersenne_step helpers and the
Histogram record rules are reused from open PR #3575
(RE-001-chain-histogram-snapshot-115), whose model in turn follows
open PR #3371 for the 109 bucket boundaries; the record impl
(0x606b130) and the seed (0x61c4080) are re-shipped byte-identical
from #3575 in this packet.
"""

import math

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# Shard-store layout (established by the re-shipped ctor 0x6071a00
# and shard-store builder 0x60716d0 from open PR #3572):
# this+0x20 level byte, this+0x28 delegate, this+0x60 records base,
# this+0x68 bucket exponent. Each shard is 0xce40 bytes: a 0x598-byte
# header holding the ticker counters (8 bytes each), then 53 records
# of 0x3c8 bytes (HistogramImpl, vtable 0x64d2b80) at shard+0x598.
SHARD_SIZE = 0xCE40
HEADER_SIZE = 0x598
RECORD_SIZE = 0x3C8
RECORD_COUNT = 53
TICKER_MAX = 0xB1          # ticker ids 0..0xb1 inclusive are recorded
HISTOGRAM_FORWARD_MAX = 0x33  # only hist ids 0..0x33 are forwarded
MASK64 = (1 << 64) - 1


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
    _exact_list(BOUNDARIES, "boundaries")
    _exact_pinned(BOUNDARIES, "boundaries")
    _exact_str(DIGEST, "digest")
    _exact_int(HEADER_SIZE, "header size", 1 << 512, -(1 << 512))
    _exact_int(HISTOGRAM_FORWARD_MAX, "histogram forward max", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(RECORD_COUNT, "record count", 1 << 512, -(1 << 512))
    _exact_int(RECORD_SIZE, "record size", 1 << 512, -(1 << 512))
    _exact_int(SHARD_SIZE, "shard size", 1 << 512, -(1 << 512))
    _exact_int(TICKER_MAX, "ticker max", 1 << 512, -(1 << 512))
    _exact_int(_MASK64, " mask64", 1 << 512, -(1 << 512))
    _exact_int(_MURMUR_M, " murmur m", 1 << 512, -(1 << 512))
    _exact_int(_MURMUR_R, " murmur r", 1 << 512, -(1 << 512))

def _exact(value, name, mask=MASK64):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _signed(value, name, bits=32):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(bits, "bits", 1 << 512, -(1 << 512))
    value = _exact(value, name, (1 << bits) - 1)
    return value - (1 << bits) if value >= (1 << (bits - 1)) else value


def _bytes(value, name):
    _exact_image_data(value, "value")
    _exact_str(name, "name")
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, memoryview):
        try:
            return value.cast("B").tobytes()
        except (TypeError, ValueError):
            raise ValueError("%s must be a contiguous byte buffer" % name)
    raise ValueError("%s must be a bytes-like buffer" % name)

# ---------------------------------------------------------------------------
# 0x60d5cd0: CPUID logical-processor picker
# ---------------------------------------------------------------------------


def cpuid_logical_count(max_leaf, leaf1_ebx):
    """The picker's exact rule.

    cpuid leaf 0 gives the max leaf in eax; when it is 0 the picker
    returns -1. Otherwise cpuid leaf 1 is read and the count is
    EBX >> 24 (the maximum number of addressable logical-processor
    IDs). max_leaf / leaf1_ebx are the injected cpuid results.
    """
    _exact_int(max_leaf, "max_leaf", 1 << 512, -(1 << 512))
    if type(leaf1_ebx) is bool or type(leaf1_ebx) is float or (isinstance(leaf1_ebx, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(leaf1_ebx) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("leaf1_ebx must be exact")
    # Both cpuid results are dwords; leaf 1 is unread when the
    # max leaf is 0 (the picker returns -1 first).
    if _exact(max_leaf, "max leaf", 0xFFFFFFFF) == 0:
        return -1
    return (_exact(leaf1_ebx, "leaf1 ebx", 0xFFFFFFFF) >> 24) & 0xFF


def pick_shard(source_value, exponent):
    """Shard index: source & ((1 << exponent) - 1)."""
    _exact_int(source_value, "source_value", 1 << 512, -(1 << 512))
    _exact_int(exponent, "exponent", 1 << 512, -(1 << 512))
    if type(exponent) is not int or not 0 <= exponent <= 63:
        raise ValueError("exponent must be an exact count 0..63")
    return _exact(source_value, "shard source") & ((1 << exponent) - 1)


# ---------------------------------------------------------------------------
# 0x61c4080: per-thread hash seed (libstdc++ _Hash_bytes over
# pthread_self); reused from open PR #3575.
# ---------------------------------------------------------------------------

_MURMUR_M = 0xC6A4A7935BD1E995
_MURMUR_R = 47
_MASK64 = (1 << 64) - 1


def _hash_bytes(data, seed):
    """libstdc++ _Hash_bytes (MurmurHash64A) over data with the given seed."""
    _exact_image_data(data, "data")
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
    data = _bytes(data, "hash data")
    seed = _exact(seed, "hash seed")
    h = (seed ^ ((len(data) * _MURMUR_M) & _MASK64)) & _MASK64
    nblocks = len(data) // 8
    for i in range(nblocks):
        k = int.from_bytes(data[i * 8:(i + 1) * 8], "little")
        k = (k * _MURMUR_M) & _MASK64
        k ^= k >> _MURMUR_R
        k = (k * _MURMUR_M) & _MASK64
        h ^= k
        h = (h * _MURMUR_M) & _MASK64
    tail = data[nblocks * 8:]
    if tail:
        # _Hash_bytes folds the tail little-endian into the low bytes.
        h ^= int.from_bytes(tail, "little")
        h = (h * _MURMUR_M) & _MASK64
    h ^= h >> _MURMUR_R
    h = (h * _MURMUR_M) & _MASK64
    h ^= h >> _MURMUR_R
    return h


class ThreadSeed:
    """The per-thread cached seed at thread-0x20 (pointer at thread-0x10).

    First use computes _Hash_bytes(&pthread_self, 8, 0xc70f6907) &
    0x7fffffff (or 1 when that is 0) and caches it; later uses return
    the cached value. Callers advance the cached value in place.
    """

    SEED_CONSTANT = 0xC70F6907

    def __init__(self, tid_bytes):
        _exact_image_data(tid_bytes, "tid_bytes")
        tid_bytes = _bytes(tid_bytes, "pthread_self bytes")
        if len(tid_bytes) != 8:
            raise ValueError("pthread_self is one qword (8 bytes)")
        self._tid_bytes = tid_bytes
        self._cached = None

    def pointer(self):
        """Return the cached seed value, computing it on first use."""
        if self._cached is None:
            v = _hash_bytes(self._tid_bytes, self.SEED_CONSTANT) & 0x7FFFFFFF
            self._cached = v if v != 0 else 1
        return _exact(self._cached, "cached seed", 0xFFFFFFFF)

    def store(self, value):
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        self._cached = _exact(value, "seed", 0xFFFFFFFF)


def mersenne_step(seed):
    """One 0x41a7 multiply mod (2**31 - 1), exactly as the binary does it.

    v = seed * 0x41a7; folded = (v & 0x7fffffff) + (v >> 31); when the
    32-bit sum overflows into bit 31, subtract 0x7fffffff once (the
    cmovs after the add, whose flags come from the add because lea
    does not touch flags). The result is the true modulus except that
    a true 0 is represented as 0x7fffffff.
    """
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
    v = _exact(seed, "seed", 0xFFFFFFFF) * 0x41A7
    folded = (v & 0x7FFFFFFF) + (v >> 31)
    folded &= 0xFFFFFFFF
    if folded & 0x80000000:
        folded = (folded - 0x7FFFFFFF) & 0xFFFFFFFF
    return folded


# ---------------------------------------------------------------------------
# HistogramImpl record (0x606b130 via the thunk 0x606b1c0); the 109
# generated bucket boundaries follow open PR #3371.
# ---------------------------------------------------------------------------


def generate_boundaries():
    """The 109 generated bucket boundaries (see #3371).

    Seed [1, 2]; cur starts at 3.0 and grows by 1.5; a pushed value
    above 109 is divided by 10 (integer) at least once, repeating
    while the pre-division value exceeds 1099, counting a factor of
    10 each time, then multiplied back.
    Stops when cur reaches 2**64.
    """
    out = [1, 2]
    cur = 3.0
    while cur < 2 ** 64:
        v = int(cur)
        if v > 109:
            f = 1
            while True:
                prev = v
                v //= 10
                f *= 10
                if prev <= 1099:
                    break
            v *= f
        out.append(v)
        cur *= 1.5
    return out


BOUNDARIES = generate_boundaries()


def bucket_index(value):
    """First index j with BOUNDARIES[j] >= value; values at or above
    the ceiling return count - 1 (std::lower_bound rule, #3371)."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_tables()
    value = _exact(value, "histogram value")
    lo, hi = 0, len(BOUNDARIES)
    while lo < hi:
        mid = (lo + hi) // 2
        if BOUNDARIES[mid] < value:
            lo = mid + 1
        else:
            hi = mid
    return min(lo, len(BOUNDARIES) - 1)


class Histogram:
    """The HistogramImpl inner record (0x606b130) as documented by #3371."""

    def __init__(self):
        self.buckets = [0] * len(BOUNDARIES)
        self.min = None
        self.max = None
        self.count = 0
        self.sum = 0
        self.sum_sq = 0

    def _fields(self):
        # Every stored qword validates before any mutation/read.
        if type(self.buckets) is not list \
                or len(self.buckets) != len(BOUNDARIES):
            raise ValueError("buckets must hold the 109 counters")
        buckets = [_exact(c, "bucket count") for c in self.buckets]
        lo = None if self.min is None else _exact(self.min, "min")
        hi = None if self.max is None else _exact(self.max, "max")
        return (buckets, lo, hi, _exact(self.count, "count"),
                _exact(self.sum, "sum"), _exact(self.sum_sq, "sum_sq"))

    def record(self, value):
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        value = _exact(value, "histogram value")
        buckets, lo, hi, count, total, total_sq = self._fields()
        buckets[bucket_index(value)] = \
            (buckets[bucket_index(value)] + 1) & MASK64
        self.buckets = buckets
        self.min = value if lo is None else min(lo, value)
        self.max = value if hi is None else max(hi, value)
        self.count = (count + 1) & MASK64
        self.sum = (total + value) & MASK64
        self.sum_sq = (total_sq + value * value) & MASK64

    def average(self):
        _b, _lo, _hi, count, total, _sq = self._fields()
        return total / count if count else 0.0

    def stddev(self):
        _b, _lo, _hi, count, total, total_sq = self._fields()
        if not count:
            return 0.0
        avg = total / count
        var = total_sq / count - avg * avg
        return math.sqrt(var) if var > 0 else 0.0

    def median(self):
        return self.percentile(50.0)

    def percentile(self, p):
        if type(p) not in (int, float):
            raise ValueError("p must be an exact number")
        if type(p) not in (int, float) or p != p \
                or p in (float("inf"), float("-inf")) \
                or not 0 <= p <= 100:
            raise ValueError("percentile must be a finite 0..100")
        buckets, _lo, _hi, count, _t, _sq = self._fields()
        if not count:
            return 0.0
        # Linear interpolation inside the bucket holding the rank,
        # matching the renderer's percentile helper (0x606b260).
        rank = p / 100.0 * count
        seen = 0
        for i, c in enumerate(buckets):
            if c == 0:
                continue
            if seen + c >= rank:
                lo = 0 if i == 0 else BOUNDARIES[i - 1]
                hi = BOUNDARIES[i]
                frac = (rank - seen) / c if c else 0.0
                return lo + frac * (hi - lo)
            seen += c
        return float(BOUNDARIES[-1])


# ---------------------------------------------------------------------------
# StatisticsImpl shard store and record slots
# ---------------------------------------------------------------------------


class Shard:
    """One 0xce40-byte shard: 178 ticker counters, then 53 records."""

    def __init__(self):
        self.tickers = [0] * (TICKER_MAX + 1)
        self.records = [Histogram() for _ in range(RECORD_COUNT)]


class StatisticsImpl:
    """The StatisticsImpl object as the record slots see it.

    level is the +0x20 byte (the ctor writes 3); delegate is the
    +0x28 pointer (None when the ctor's argument was zeroed);
    exponent is the +0x68 bucket exponent and shards the records
    base at +0x60. slot_d8 holds the object's vtable slot 0xd8
    target: the canonical 0x606fef0 by default, or an override
    callable taking (stats, hist_id, value).
    """

    CANONICAL_D8 = 0x606FEF0

    def __init__(self, level=3, exponent=3, delegate=None):
        _exact_int(level, "level", 1 << 512, -(1 << 512))
        _exact_int(exponent, "exponent", 1 << 512, -(1 << 512))
        if delegate is not None:
            _exact_obj(delegate, "delegate")
        self.level = _exact(level, "level", 0xFF)
        if type(exponent) is not int or not 0 <= exponent <= 10:
            raise ValueError("exponent must be an exact count 0..10 "
                             "(the shard-store allocation bound)")
        self.delegate = delegate
        self.exponent = exponent
        self.shards = [Shard() for _ in range(1 << exponent)]
        self.slot_d8 = self.CANONICAL_D8

    def _validate_store(self):
        if type(self.exponent) is not int \
                or not 0 <= self.exponent <= 10:
            raise ValueError("exponent must be an exact count 0..10")
        if type(self.shards) is not list \
                or len(self.shards) != (1 << self.exponent):
            raise ValueError("shard store does not match exponent")
        for shard in self.shards:
            if not isinstance(shard, Shard) \
                    or type(shard.tickers) is not list \
                    or len(shard.tickers) != TICKER_MAX + 1 \
                    or type(shard.records) is not list \
                    or len(shard.records) != RECORD_COUNT:
                raise ValueError("malformed shard in store")
            # Every counter/record validates before the seed can
            # advance in _shard_for, so refusal is atomic.
            for counter in shard.tickers:
                _exact(counter, "ticker counter")
            for record in shard.records:
                if not isinstance(record, Histogram):
                    raise ValueError("malformed record in store")
                record._fields()

    def _shard_for(self, cpu_count, seed):
        """Shard pick shared by all three record slots.

        Returns (shard_index, used_seed). When the picker returns a
        negative count the caller's per-thread seed is advanced by
        one mersenne step and that value picks the shard.
        """
        _exact_int(cpu_count, "cpu_count", 1 << 512, -(1 << 512))
        _exact_obj(seed, "seed")
        cpu_count = _signed(cpu_count, "cpu count")
        if cpu_count >= 0:
            # The seed is unread on the CPUID arm.
            return pick_shard(cpu_count, self.exponent), None
        if not isinstance(seed, ThreadSeed):
            raise ValueError("seed must be a ThreadSeed")
        new_seed = mersenne_step(seed.pointer())
        seed.store(new_seed)
        return pick_shard(new_seed, self.exponent), new_seed

    def record_ticker(self, ticker_id, value, cpu_count, seed):
        """Slot 0xb0 (0x606fba0): record one ticker value.

        Returns True when the value was recorded. The level gate
        (level byte == 0) and the id gate (id > 0xb1) both return
        without recording and without forwarding. The delegate, when
        present, receives the same (id, value) through its slot 0xb0.
        """
        _exact_int(ticker_id, "ticker_id", 1 << 512, -(1 << 512))
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        _exact_int(cpu_count, "cpu_count", 1 << 512, -(1 << 512))
        _exact_obj(seed, "seed")
        ticker_id = _exact(ticker_id, "ticker id", 0xFFFFFFFF)
        if ticker_id > TICKER_MAX:
            return False
        if _exact(self.level, "level", 0xFF) == 0:
            return False
        # Value, store, counter and delegate all validate before
        # the counter moves or the seed advances.
        value = _exact(value, "ticker value")
        self._validate_store()
        if self.delegate is not None and not callable(
                getattr(self.delegate, "record_ticker", None)):
            raise ValueError("delegate has no record_ticker slot")
        shard_index, _ = self._shard_for(cpu_count, seed)
        shard = self.shards[shard_index]
        counter = _exact(shard.tickers[ticker_id], "ticker counter")
        shard.tickers[ticker_id] = (counter + value) & MASK64
        if self.delegate is not None:
            self.delegate.record_ticker(ticker_id, value, cpu_count, seed)
        return True

    def record_histogram(self, hist_id, value, cpu_count, seed):
        """Slot 0xd8 (0x606fef0): record one histogram sample.

        Returns True when the sample was recorded. The level gate
        (level <= 1) returns without recording and without
        forwarding. The sample lands in the picked shard's record
        hist_id through its slot 0x20 (the record thunk). The
        delegate, when present, receives the same (id, value)
        through its slot 0xd8 only when hist_id <= 0x33.
        """
        _exact_int(hist_id, "hist_id", 1 << 512, -(1 << 512))
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        _exact_int(cpu_count, "cpu_count", 1 << 512, -(1 << 512))
        if seed is not None:
            _exact_obj(seed, "seed")
        if _exact(self.level, "level", 0xFF) <= 1:
            return False
        hist_id = _exact(hist_id, "histogram id", 0xFFFFFFFF)
        if hist_id >= RECORD_COUNT:
            raise ValueError("histogram id past the record store")
        value = _exact(value, "histogram value")
        self._validate_store()
        if hist_id <= HISTOGRAM_FORWARD_MAX \
                and self.delegate is not None and not callable(
                    getattr(self.delegate, "record_histogram", None)):
            raise ValueError("delegate has no record_histogram slot")
        shard_index, _ = self._shard_for(cpu_count, seed)
        shard = self.shards[shard_index]
        shard.records[hist_id].record(value)
        if hist_id <= HISTOGRAM_FORWARD_MAX and self.delegate is not None:
            self.delegate.record_histogram(hist_id, value, cpu_count, seed)
        return True

    def record_histogram_entry(self, hist_id, value, cpu_count, seed):
        """Slot 0xd0 (0x606ffd0): histogram entry with a canonical check.

        When this object's slot 0xd8 is not the canonical 0x606fef0,
        the call is tail-dispatched to that slot instead (the level
        gate is not consulted); otherwise the canonical body above
        runs. Returns whatever the dispatched call returns.
        """
        _exact_int(hist_id, "hist_id", 1 << 512, -(1 << 512))
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        _exact_int(cpu_count, "cpu_count", 1 << 512, -(1 << 512))
        _exact_obj(seed, "seed")
        if callable(self.slot_d8):
            return self.slot_d8(self, hist_id, value, cpu_count, seed)
        if _exact(self.slot_d8, "slot 0xd8") != self.CANONICAL_D8:
            raise ValueError("slot 0xd8 must be callable or canonical")
        return self.record_histogram(hist_id, value, cpu_count, seed)
