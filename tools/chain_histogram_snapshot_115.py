"""Python model of RE-001 chain-histogram snapshot (node #115).

Models the behaviour pinned by research/work-items/
RE-001-chain-histogram-snapshot-115/ from the digest-verified work
binary (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
HashLinkListRep slot 0x90 (0x605feb0) rebuilds its entry index, measures
the per-bucket chain-length distribution into a stack HistogramImpl, renders
it and logs it. The model implements only the semantics established in the
packet; virtual dispatches (the slot-0x20 size source, the slot-0x18 node
allocator, the slot-0x08 comparator, the logger's slots) are injected as
callables, and the HistogramImpl record/render rules follow open PR #3371.
"""

import math

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# ---------------------------------------------------------------------------
# 0x605cfa0: block-size normalizer
# ---------------------------------------------------------------------------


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
    _exact_str(LOG_FORMAT, "log format")
    _exact_int(_MASK64, " mask64", 1 << 512, -(1 << 512))
    _exact_int(_MURMUR_M, " murmur m", 1 << 512, -(1 << 512))
    _exact_int(_MURMUR_R, " murmur r", 1 << 512, -(1 << 512))

def normalize_block_size(n):
    """Clamp to [0x1000, 0x80000000) then round up to a multiple of 16.

    n <= 0x1000 -> 0x1000; n >= 0x80000000 -> 0x1000; otherwise the
    smallest multiple of 16 >= n.
    """
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    _exact_tables()
    n &= (1 << 64) - 1
    if n <= 0x1000:
        return 0x1000
    if n >= 0x80000000:
        return 0x1000
    if n & 0xF:
        return (n & ~0xF) + 0x10
    return n


# ---------------------------------------------------------------------------
# 0x61c4080: per-thread hash seed (libstdc++ _Hash_bytes over pthread_self)
# ---------------------------------------------------------------------------

_MURMUR_M = 0xC6A4A7935BD1E995
_MURMUR_R = 47
_MASK64 = (1 << 64) - 1


def _hash_bytes(data, seed):
    """libstdc++ _Hash_bytes (MurmurHash64A) over data with the given seed."""
    _exact_image_data(data, "data")
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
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
    the cached value. The insert advances the cached value in place.
    """

    SEED_CONSTANT = 0xC70F6907

    def __init__(self, tid_bytes):
        _exact_image_data(tid_bytes, "tid_bytes")
        self._tid_bytes = bytes(tid_bytes)
        self._cached = None

    def pointer(self):
        """Return the cached seed value, computing it on first use."""
        if self._cached is None:
            v = _hash_bytes(self._tid_bytes, self.SEED_CONSTANT) & 0x7FFFFFFF
            self._cached = v if v != 0 else 1
        return self._cached

    def store(self, value):
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        self._cached = value & 0xFFFFFFFF


def mersenne_step(seed):
    """One 0x41a7 multiply mod (2**31 - 1), exactly as 0x605f340 does it.

    v = seed * 0x41a7; folded = (v & 0x7fffffff) + (v >> 31); when the
    32-bit sum overflows into bit 31, subtract 0x7fffffff once (the
    cmovs after the add, whose flags come from the add because lea
    does not touch flags). The result is the true modulus except that
    a true 0 is represented as 0x7fffffff.
    """
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
    v = seed * 0x41A7
    folded = (v & 0x7FFFFFFF) + (v >> 31)
    folded &= 0xFFFFFFFF
    if folded & 0x80000000:
        folded = (folded - 0x7FFFFFFF) & 0xFFFFFFFF
    return folded


def advance_seed(seed, step, count):
    """The insert's rehash seed advance (0x605f340, 0x605f4bc..0x605f529).

    Returns (new_seed, new_size). When count <= 1 the loop is skipped
    and the size stays 1. Otherwise the seed is multiplied until it
    reaches step (size = iterations + 1) or the iteration count hits
    count (size = iterations + 2).
    """
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
    _exact_int(step, "step", 1 << 512, -(1 << 512))
    _exact_int(count, "count", 1 << 512, -(1 << 512))
    if count <= 1:
        return seed, 1
    r12 = 1
    while True:
        seed = mersenne_step(seed)
        ecx = r12 + 1
        if seed >= step:
            return seed, ecx
        if ecx == count:
            return seed, r12 + 2
        r12 = ecx


# ---------------------------------------------------------------------------
# HistogramImpl record/render rules (pinned by open PR #3371)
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
    lo, hi = 0, len(BOUNDARIES)
    while lo < hi:
        mid = (lo + hi) // 2
        if BOUNDARIES[mid] < value:
            lo = mid + 1
        else:
            hi = mid
    return min(lo, len(BOUNDARIES) - 1)


class Histogram:
    """The HistogramImpl inner record (0x606b130) plus the ToString
    renderer (0x606b6f0) as documented by #3371."""

    def __init__(self):
        self.buckets = [0] * len(BOUNDARIES)
        self.min = None
        self.max = None
        self.count = 0
        self.sum = 0
        self.sum_sq = 0

    def record(self, value):
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        value &= (1 << 64) - 1
        self.buckets[bucket_index(value)] += 1
        self.min = value if self.min is None else min(self.min, value)
        self.max = value if self.max is None else max(self.max, value)
        self.count += 1
        self.sum = (self.sum + value) & ((1 << 64) - 1)
        self.sum_sq = (self.sum_sq + value * value) & ((1 << 64) - 1)

    def average(self):
        return self.sum / self.count if self.count else 0.0

    def stddev(self):
        if not self.count:
            return 0.0
        avg = self.average()
        var = self.sum_sq / self.count - avg * avg
        return math.sqrt(var) if var > 0 else 0.0

    def median(self):
        return self.percentile(50.0)

    def percentile(self, p):
        if type(p) not in (int, float):
            raise ValueError("p must be an exact number")
        if not self.count:
            return 0.0
        # Linear interpolation inside the bucket holding the rank,
        # matching the renderer's percentile helper (0x606b260).
        rank = p / 100.0 * self.count
        seen = 0
        for i, c in enumerate(self.buckets):
            if c == 0:
                continue
            if seen + c >= rank:
                lo = 0 if i == 0 else BOUNDARIES[i - 1]
                hi = BOUNDARIES[i]
                frac = (rank - seen) / c if c else 0.0
                return lo + frac * (hi - lo)
            seen += c
        return float(BOUNDARIES[-1])

    def render(self):
        """The renderer's exact line shapes (see #3371)."""
        lines = []
        lines.append("Count: %d Average: %.4f  StdDev: %.2f\n"
                     % (self.count, self.average(), self.stddev()))
        if self.count:
            lines.append("Min: %d  Median: %.4f  Max: %d\n"
                         % (self.min, self.median(), self.max))
        else:
            lines.append("Min: %d  Median: %.4f  Max: %d\n"
                         % (0, 0.0, 0))
        lines.append("Percentiles: P50: %.2f P75: %.2f P99: %.2f "
                     "P99.9: %.2f P99.99: %.2f\n"
                     % (self.percentile(50.0), self.percentile(75.0),
                        self.percentile(99.0), self.percentile(99.9),
                        self.percentile(99.99)))
        lines.append("-" * 54 + "\n")
        cum = 0
        for i, c in enumerate(self.buckets):
            if c == 0:
                continue
            pct = 100.0 * c / self.count
            cum += c
            cum_pct = 100.0 * cum / self.count
            lo = 0 if i == 0 else BOUNDARIES[i - 1]
            lines.append("%c %7d, %7d ] %8d %7.3f%% %7.3f%% %s\n"
                         % ("[" if i == 0 else "(", lo, BOUNDARIES[i], c,
                            pct, cum_pct, "#" * round(pct / 5)))
        return "".join(lines)


# ---------------------------------------------------------------------------
# 0x605dd90: rocksdb::Arena (observable state only)
# ---------------------------------------------------------------------------


class Arena:
    """The Arena built by 0x605dd90 (vtable 0x64d1fb8).

    block_size is the normalized hint; each of the two tables holds a
    64-byte slot block and a 512-byte data block; the tail struct
    carries the 0x800 constants and the rounded arg4.
    """

    SIZE = 0x8F0

    def __init__(self, size_hint, arg3=0, arg4=0):
        _exact_int(size_hint, "size_hint", 1 << 512, -(1 << 512))
        _exact_int(arg3, "arg3", 1 << 512, -(1 << 512))
        _exact_int(arg4, "arg4", 1 << 512, -(1 << 512))
        self.normalized_size = normalize_block_size(size_hint)
        self.slot_blocks = 2  # two 64-byte blocks (8 slots each)
        self.data_blocks = 2  # two 512-byte blocks
        self.tail = {
            "size_ptr": "out+0x810",
            "base_ptr": "out+0x10",
            "const_a": 0x800,
            "rounded_arg4": (arg4 if arg4 == 0 or arg4 >= self.normalized_size
                             else ((self.normalized_size - 1) // arg4 + 1) * arg4),
            "const_b": 0x800,
            "arg3": arg3,
        }
        self.counter_add_calls = []
        if arg3 != 0:
            # counter_add 0x605e830(arg3, 0x800)
            self.counter_add_calls.append((arg3, 0x800))


# ---------------------------------------------------------------------------
# 0x605f290 / 0x605f340: the 0x38-byte index
# ---------------------------------------------------------------------------


class Index38:
    """The index built by 0x605f290 and grown by 0x605f340.

    count/divisor/step mirror the struct fields; array A holds
    count+1 zeroed head slots, array B holds count tail pointers all
    starting at A; insert appends keys to per-bucket chains ordered by
    the injected comparator, advancing the shared thread seed and
    growing the arrays exactly as the binary's arithmetic dictates.
    """

    SIZE = 0x38

    def __init__(self, count, divisor, key_obj, allocator, thread_seed):
        _exact_int(count, "count", 1 << 512, -(1 << 512))
        _exact_int(divisor, "divisor", 1 << 512, -(1 << 512))
        _exact_obj(key_obj, "key_obj")
        _exact_obj(allocator, "allocator")
        _exact_obj(thread_seed, "thread_seed")
        self.count = count
        self.divisor = divisor
        self.step = 0x80000000 // divisor
        self.key_obj = key_obj
        self.allocator = allocator
        self.thread_seed = thread_seed
        self.array_a = [None] * (count + 1)  # heads, zeroed
        self.array_b = [self.array_a] * count  # tails, all start at A
        self.capacity = 1  # +0x20
        self.size_marker = 1  # +0x30
        self.chains = {}  # bucket -> ordered list of keys

    def _bucket_for(self, key):
        _exact_int(key, "key", 1 << 512, -(1 << 512))
        return (key * 0x41A7) % 0x7FFFFFFF % max(self.count, 1)

    def insert(self, key, comparator):
        """Insert one key; returns the bucket it landed in."""
        _exact_int(key, "key", 1 << 512, -(1 << 512))
        _exact_callable(comparator, "comparator")
        bucket = self._bucket_for(key)
        chain = self.chains.setdefault(bucket, [])
        # Ordered insert by the comparator (negative => key sorts first).
        pos = 0
        while pos < len(chain) and comparator(chain[pos], key) < 0:
            pos += 1
        chain.insert(pos, key)
        if len(chain) > self.capacity:
            # Rehash: advance the thread seed, grow the arrays.
            seed = self.thread_seed.pointer()
            seed, new_size = advance_seed(seed, self.step, self.count)
            self.thread_seed.store(seed)
            if self.capacity < new_size:
                self.capacity = new_size
                self.size_marker = new_size
        return bucket


# ---------------------------------------------------------------------------
# 0x5fcef60: level-gated log dispatch
# ---------------------------------------------------------------------------


class LogGate:
    """The log gate: slot 0x40 returns the level; <= 1 emits through
    slot 0x28 with level 1, > 1 drops the message."""

    def __init__(self, level_fn, emit_fn):
        _exact_callable(level_fn, "level_fn")
        _exact_callable(emit_fn, "emit_fn")
        self.level_fn = level_fn
        self.emit_fn = emit_fn
        self.emitted = []

    def log(self, fmt, *args):
        _exact_str(fmt, "fmt")
        if self.level_fn() > 1:
            return False
        rendered = fmt % args if args else fmt
        self.emit_fn(1, rendered)
        self.emitted.append(rendered)
        return True


# ---------------------------------------------------------------------------
# 0x605feb0: the host — rebuild, measure, report
# ---------------------------------------------------------------------------

LOG_FORMAT = "hashLinkedList Entry distribution among buckets: %s"


class HashLinkListRep:
    """The rep object (this) behind the host: bucket array, key object,
    logger, report flag."""

    def __init__(self, buckets, key_obj, logger, report_flag, size_source):
        _exact_list(buckets, "buckets")
        _exact_obj(key_obj, "key_obj")
        if logger is not None:
            _exact_obj(logger, "logger")
        _exact_int(report_flag, "report_flag", 1 << 512, -(1 << 512))
        _exact_callable(size_source, "size_source")
        self.buckets = buckets  # list of chain heads (or None)
        self.key_obj = key_obj
        self.logger = logger
        self.report_flag = report_flag
        self.size_source = size_source  # slot-0x20 size getter


def rebuild_and_report(rep, allocator, thread_seed, comparator):
    """The host 0x605feb0 end to end.

    Builds an Arena from the rep's size source, builds a 12-bucket /
    divisor-4 index, walks every bucket's chains inserting each entry
    (counting per bucket), records each per-bucket count into a stack
    histogram when the report flag is set, renders and logs the
    histogram, and returns (iterator, histogram, rendered_text).
    The iterator is modelled as the (index, arena) pair the binary
    installs under the FullListIterator vtable.
    """
    _exact_obj(rep, "rep")
    _exact_obj(allocator, "allocator")
    _exact_obj(thread_seed, "thread_seed")
    _exact_callable(comparator, "comparator")
    _exact_tables()
    arena = Arena(rep.size_source(), 0, 0)
    index = Index38(0xC, 0x4, rep.key_obj, allocator, thread_seed)
    hist = Histogram()
    for head in rep.buckets:
        count = 0
        node = head
        while node is not None:
            index.insert(node.key, comparator)
            count += 1
            node = node.next
        if rep.report_flag:
            hist.record(count)
    rendered = ""
    if rep.report_flag and rep.logger is not None:
        rendered = hist.render()
        gate = LogGate(rep.logger.level, rep.logger.emit)
        gate.log(LOG_FORMAT, rendered)
    iterator = {"index": index, "arena": arena,
                "vtable": 0x64D2090}  # FullListIterator
    return iterator, hist, rendered


class ChainNode:
    def __init__(self, key, nxt=None):
        _exact_int(key, "key", 1 << 512, -(1 << 512))
        if nxt is not None:
            _exact_obj(nxt, "nxt")
        self.key = key
        self.next = nxt


class FakeLogger:
    def __init__(self, level):
        _exact_int(level, "level", 1 << 512, -(1 << 512))
        self._level = level
        self.emitted = []

    def level(self):
        return self._level

    def emit(self, level, text):
        _exact_int(level, "level", 1 << 512, -(1 << 512))
        _exact_str(text, "text")
        self.emitted.append((level, text))
