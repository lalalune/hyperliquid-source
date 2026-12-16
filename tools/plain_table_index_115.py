"""Node #115 plain-table index builder model (RE-001).

Models the per-key record host 0x6198900 and the dump host 0x6198d40
of rocksdb/table/plain/plain_table_index.cc, together with their
callees: the chunked entry store (0x6198790), the run-length
HistogramImpl (0x606b130 via the thunk 0x606b1c0), the varint encoder
(0x61bd410), the serializer (0x6198370), the bucket-count computer
(0x6198230), the chain gather (0x6198290), rocksdb::Hash (0x61c34a0)
and the hex encoder (0x61c7e30).

Grounding: research/work-items/RE-001-plain-table-index-115/
(evidence packet: raw objdump excerpts, records.json, verify.py).
The hash is implemented from the binary disassembly; its
authoritative pin is dd12m54's open PR #3525
(RE-001-hash-entry-61c34a0-115) and is only referenced here.
The HistogramImpl family is re-shipped from open PR #3371 and the
hex encoder from open PR #3585 (originally #3561).

The owner struct is modelled with the fields the hosts actually
touch; the allocator behind (*owner)->vtable[0x18] is a
harness-supplied callback, and the +0x758 flag is an input (the
binary never sets it to 1 inside the pinned windows).
"""

import math

HASH_SEED = 397
HASH_MIX = 0xC6A4A793
MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF
EMPTY_BUCKET = 0x7FFFFFFF
MULTI_FLAG = 0x80000000
SOURCE_FILE = "table/plain/plain_table_index.cc"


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
    _exact_int(EMPTY_BUCKET, "empty bucket", 1 << 512, -(1 << 512))
    _exact_int(HASH_MIX, "hash mix", 1 << 512, -(1 << 512))
    _exact_int(HASH_SEED, "hash seed", 1 << 512, -(1 << 512))
    _exact_int(MASK32, "mask32", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(MULTI_FLAG, "multi flag", 1 << 512, -(1 << 512))
    _exact_str(SOURCE_FILE, "source file")

def _u64(value):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    return value & MASK64


def _u32(value):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    return value & MASK32


def _sign_extend_byte(byte):
    _exact_int(byte, "byte", 1 << 512, -(1 << 512))
    return byte - 256 if byte >= 0x80 else byte


def rocksdb_hash(data, seed=HASH_SEED):
    """rocksdb::Hash(data, len, seed) at 0x61c34a0.

    h = (len * 0xc6a4a793) ^ seed; per 4-byte word w:
    h += w; h = (h * m) ^ ((h * m) >> 16). Tail of 1-3 bytes:
    h += sign_extend(data[k]) << (8 * k) for the remaining bytes,
    low byte first, then h = (h * m) ^ ((h * m) >> 24). A length
    that is a multiple of 4 returns h with no final mix, so
    Hash(b"", 397) == 397.
    """
    if type(data) not in (bytes, bytearray, memoryview):
        raise ValueError("data must be an exact bytes-like buffer")
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
    _exact_tables()
    h = _u32(len(data) * HASH_MIX) ^ seed
    pos = 0
    while pos + 4 <= len(data):
        word = int.from_bytes(data[pos:pos + 4], "little")
        h = _u32(h + word)
        mixed = _u32(h * HASH_MIX)
        h = mixed ^ (mixed >> 16)
        pos += 4
    tail = len(data) - pos
    if tail:
        for k in range(tail):
            h = _u32(h + (_sign_extend_byte(data[pos + k]) << (8 * k)))
        mixed = _u32(h * HASH_MIX)
        h = mixed ^ (mixed >> 24)
    return h


def hex_encode(data, flag):
    """Hex encoder 0x61c7e30: flag 0 raw-copies the slice; any other
    flag renders each byte as two UPPERCASE hex characters."""
    if type(data) not in (bytes, bytearray, memoryview):
        raise ValueError("data must be an exact bytes-like buffer")
    _exact_int(flag, "flag", 1 << 512, -(1 << 512))
    if flag == 0:
        return bytes(data)
    return "".join("%02X" % b for b in data).encode("ascii")


def varint_len(value):
    """Unsigned LEB128 length: 1 byte to 0x7f, 2 to 0x3fff, 3 to
    0x1fffff, 4 to 0xfffffff, else 5."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    value &= MASK32
    if value <= 0x7F:
        return 1
    if value <= 0x3FFF:
        return 2
    if value <= 0x1FFFFF:
        return 3
    if value <= 0xFFFFFFF:
        return 4
    return 5


def varint_encode(value):
    """Unsigned LEB128 encoding, as written by 0x61bd410."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    value &= MASK32
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def bucket_index(value, boundaries):
    """Bucket index 0x606afa0: std::lower_bound over the boundaries —
    the first index j with boundaries[j] >= value; value >= last
    boundary returns count - 1."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    if type(boundaries) not in (list, tuple):
        raise ValueError("boundaries must be an exact list or tuple")
    for _e in boundaries:
        _exact_int(_e, "boundaries entry", 1 << 512, -(1 << 512))
    _exact_tables()
    if value >= boundaries[-1]:
        return len(boundaries) - 1
    lo, hi = 0, len(boundaries)
    while lo < hi:
        mid = (lo + hi) // 2
        if boundaries[mid] < value:
            lo = mid + 1
        else:
            hi = mid
    return lo


def load_boundaries(path):
    """Read the 109 histogram boundaries from boundaries.tsv."""
    _exact_path_or_text(path, "path")
    rows = []
    with open(path) as handle:
        header = handle.readline()
        assert header.strip() == "index\tboundary"
        for line in handle:
            index, value = line.split("\t")
            rows.append((int(index), int(value)))
    assert [index for index, _ in rows] == list(range(len(rows)))
    return [value for _, value in rows]


class Histogram:
    """HistogramImpl data subobject (0x606b130 and friends).

    min starts at the last boundary, max at 0, count/sum/sumsq at 0.
    """

    def __init__(self, boundaries):
        if type(boundaries) not in (list, tuple):
            raise ValueError("boundaries must be an exact list or tuple")
        for _e in boundaries:
            _exact_int(_e, "boundaries entry", 1 << 512, -(1 << 512))
        self.boundaries = list(boundaries)
        self.min = self.boundaries[-1]
        self.max = 0
        self.count = 0
        self.sum = 0
        self.sum_of_squares = 0
        self.buckets = [0] * len(self.boundaries)

    def record(self, value):
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        bucket = bucket_index(value, self.boundaries)
        self.buckets[bucket] += 1
        if value < self.min:
            self.min = value
        if value > self.max:
            self.max = value
        self.count += 1
        self.sum = _u64(self.sum + value)
        self.sum_of_squares = _u64(self.sum_of_squares + value * value)

    def average(self):
        if self.count == 0:
            return 0.0
        return self.sum / self.count

    def stddev(self):
        if self.count == 0:
            return 0.0
        count = float(self.count)
        variance = (count * self.sum_of_squares - self.sum * self.sum) / (count * count)
        if variance < 0.0:
            return 0.0
        return math.sqrt(variance)

    def percentile(self, pct):
        """Percentile 0x606b260, clamped to [min, max]; an empty
        bucket returns its lower boundary; past the last bucket
        returns (double)max; an empty histogram returns 0.0."""
        if type(pct) not in (int, float):
            raise ValueError("pct must be an exact number")
        threshold = self.count * (pct / 100.0)
        if len(self.buckets) == 0:
            return float(self.max)
        running = 0
        for index, bucket_count in enumerate(self.buckets):
            running += bucket_count
            # The binary walks while running <= threshold (signed path:
            # jae jumps only when running > threshold), so a threshold
            # landing exactly on a bucket boundary continues to the
            # next non-empty bucket and skips any empty bucket's range.
            if running > threshold:
                if index == 0:
                    lower = 0
                else:
                    lower = self.boundaries[index - 1]
                upper = self.boundaries[index]
                if bucket_count == 0:
                    value = float(lower)
                else:
                    value = lower + ((threshold - (running - bucket_count)) / bucket_count) * (upper - lower)
                return min(max(value, float(self.min)), float(self.max))
        return float(self.max)

    def median(self):
        return self.percentile(50.0)

    def to_string(self):
        """Renderer 0x606b6f0: the exact ToString text form."""
        lines = []
        lines.append("Count: %d Average: %.4f  StdDev: %.2f\n"
                     % (self.count, self.average(), self.stddev()))
        if self.count == 0:
            lines.append("Min: %d  Median: %.4f  Max: %d\n"
                         % (0, self.median(), 0))
        else:
            lines.append("Min: %d  Median: %.4f  Max: %d\n"
                         % (self.min, self.median(), self.max))
        lines.append("Percentiles: P50: %.2f P75: %.2f P99: %.2f "
                     "P99.9: %.2f P99.99: %.2f\n"
                     % (self.percentile(50.0), self.percentile(75.0),
                        self.percentile(99.0), self.percentile(99.9),
                        self.percentile(99.99)))
        lines.append("-" * 54 + "\n")
        if self.count:
            per_unit = 100.0 / self.count
            running = 0
            for index, bucket_count in enumerate(self.buckets):
                if bucket_count == 0:
                    continue
                running += bucket_count
                if index == 0:
                    lower, bracket = 0, "["
                else:
                    lower, bracket = self.boundaries[index - 1], "("
                upper = self.boundaries[index]
                pct = bucket_count * per_unit
                cum_pct = running * per_unit
                lines.append("%c %7d, %7d ] %8d %7.3f%% %7.3f%% "
                             % (bracket, lower, upper, bucket_count, pct, cum_pct))
                lines.append("#" * int(pct / 5.0 + 0.5) + "\n")
        return "".join(lines)


class Entry:
    """One 16-byte chunked-store entry: {u32 hash, u32 arg4, u64 next}."""

    __slots__ = ("hash", "arg4", "next")

    def __init__(self, hash_value, arg4):
        _exact_int(hash_value, "hash_value", 1 << 512, -(1 << 512))
        _exact_int(arg4, "arg4", 1 << 512, -(1 << 512))
        self.hash = hash_value
        self.arg4 = arg4
        self.next = None


class ChunkedStore:
    """The +0x728 chunked entry store (0x6198790 / 0x61985f0).

    entries_per_chunk is the chunk capacity; chunks grow by
    appending a fresh chunk when the current one fills.
    """

    def __init__(self, entries_per_chunk):
        _exact_int(entries_per_chunk, "entries_per_chunk", 1 << 512, -(1 << 512))
        self.entries_per_chunk = entries_per_chunk
        self.chunks = [[]]
        self.used_in_last = 0

    def append(self, hash_value, arg4):
        _exact_int(hash_value, "hash_value", 1 << 512, -(1 << 512))
        _exact_int(arg4, "arg4", 1 << 512, -(1 << 512))
        if self.used_in_last != self.entries_per_chunk:
            self.chunks[-1].append(Entry(hash_value, arg4))
            self.used_in_last += 1
        else:
            self.chunks.append([Entry(hash_value, arg4)])
            self.used_in_last = 1

    def entries(self):
        out = []
        for chunk in self.chunks:
            out.extend(chunk)
        return out

    def total(self):
        return sum(len(chunk) for chunk in self.chunks)


class PlainTableIndex:
    """The plain-table index builder owner (record host 0x6198900
    and dump host 0x6198d40).

    allocate(total) must return a writable bytearray of at least
    total bytes (the allocator behind (*owner)->vtable[0x18]).
    log_records collects (level, text) pairs the hosts log through
    0x5fceda0; nothing is printed.
    """

    def __init__(self, boundaries, entries_per_chunk=4, sample_interval=0,
                 bucket_gate=0, ratio=0.0, allocate=None):
        if type(boundaries) not in (list, tuple):
            raise ValueError("boundaries must be an exact list or tuple")
        for _e in boundaries:
            _exact_int(_e, "boundaries entry", 1 << 512, -(1 << 512))
        _exact_int(entries_per_chunk, "entries_per_chunk", 1 << 512, -(1 << 512))
        _exact_int(sample_interval, "sample_interval", 1 << 512, -(1 << 512))
        _exact_int(bucket_gate, "bucket_gate", 1 << 512, -(1 << 512))
        if type(ratio) not in (int, float):
            raise ValueError("ratio must be an exact number")
        if allocate is not None:
            _exact_callable(allocate, "allocate")
        self.boundaries = list(boundaries)
        self.histogram = Histogram(boundaries)
        self.store = ChunkedStore(entries_per_chunk)
        self.last_key = b""
        self.stored_hash = 0
        self.total_keys = 0
        self.run_length = 0
        self.flag_758 = False
        self.flag_759 = False
        self.sample_interval = sample_interval
        self.bucket_gate = bucket_gate
        self.ratio = ratio
        self.bucket_count = 0
        self.suffix_size = 0
        self.allocate = allocate or (lambda total: bytearray(total))
        self.log_records = []

    def _log(self, level, text):
        _exact_int(level, "level", 1 << 512, -(1 << 512))
        _exact_str(text, "text")
        self.log_records.append((level, text))

    def _counter_path(self):
        self.run_length += 1
        if self.sample_interval != 0 and self.run_length % self.sample_interval == 0:
            self.flag_759 = True
        self.flag_758 = False

    def _main_body(self, key, arg4):
        if type(key) not in (bytes, bytearray, memoryview):
            raise ValueError("key must be an exact bytes-like buffer")
        _exact_int(arg4, "arg4", 1 << 512, -(1 << 512))
        self.run_length = 0
        self.last_key = hex_encode(key, 0)
        self.stored_hash = rocksdb_hash(key, HASH_SEED)
        self.flag_759 = True
        self.store.append(self.stored_hash, arg4)
        self.flag_759 = False
        self._counter_path()

    def record_key(self, key, arg4):
        """Record host 0x6198900: track runs of identical keys,
        record the finished run length into the histogram on a key
        change, and append one (hash, arg4) entry per new (or
        re-sampled) key."""
        if type(key) not in (bytes, bytearray, memoryview):
            raise ValueError("key must be an exact bytes-like buffer")
        _exact_int(arg4, "arg4", 1 << 512, -(1 << 512))
        if self.flag_758:
            self.total_keys += 1
            self._main_body(key, arg4)
            return
        if hex_encode(key, 0) != self.last_key:
            self.total_keys += 1
            self.histogram.record(self.run_length)
            self._main_body(key, arg4)
        else:
            if self.flag_759:
                self.store.append(self.stored_hash, arg4)
                self.flag_759 = False
            self._counter_path()

    def compute_bucket_count(self):
        """Bucket-count computer 0x6198230."""
        if self.bucket_gate == 0 or self.ratio <= 0.0:
            return 1
        return int(self.total_keys * (1.0 / self.ratio)) + 1

    def dump(self):
        """Dump host 0x6198d40: gather the chains, record the final
        run, render and log the histogram, serialize the index.
        Returns (buffer, size)."""
        self.bucket_count = self.compute_bucket_count()
        count = self.bucket_count
        heads = [None] * count
        counts = [0] * count
        for entry in self.store.entries():
            bucket = entry.hash % count
            entry.next = heads[bucket]
            heads[bucket] = entry
            counts[bucket] += 1
        self.suffix_size = sum(c * 4 + varint_len(c) for c in counts if c > 1)
        self.histogram.record(self.run_length)
        text = self.histogram.to_string()
        self._log(1, "[%s:101] Number of Keys per prefix Histogram: %s"
                  % (SOURCE_FILE, text))
        buffer = self.serialize(heads, counts)
        return buffer

    def serialize(self, heads, counts):
        """Serializer 0x6198370: [varint bucket_count][varint
        key_count][bucket_count x u32 slots][suffix area]."""
        _exact_list(heads, "heads")
        if type(counts) not in (list, tuple):
            raise ValueError("counts must be an exact list or tuple")
        for _e in counts:
            _exact_int(_e, "counts entry", 1 << 512, -(1 << 512))
        count = self.bucket_count
        total = (varint_len(count) + varint_len(self.total_keys)
                 + self.suffix_size + count * 4)
        self._log(0, "[%s:156] Reserving %u bytes for plain table's sub_index"
                  % (SOURCE_FILE, self.suffix_size))
        buf = self.allocate(total)
        pos = 0
        for value in (count, self.total_keys):
            encoded = varint_encode(value)
            buf[pos:pos + len(encoded)] = encoded
            pos += len(encoded)
        slot_base = pos
        suffix_base = slot_base + count * 4
        suffix_off = 0
        for index in range(count):
            if counts[index] == 0:
                slot = EMPTY_BUCKET
            elif counts[index] == 1:
                slot = heads[index].arg4
            else:
                slot = suffix_off | MULTI_FLAG
                write_at = suffix_base + suffix_off
                encoded = varint_encode(counts[index])
                buf[write_at:write_at + len(encoded)] = encoded
                write_at += len(encoded)
                chain = []
                node = heads[index]
                while node is not None:
                    chain.append(node)
                    node = node.next
                for position, node in enumerate(chain):
                    slot_pos = write_at + (len(chain) - 1 - position) * 4
                    buf[slot_pos:slot_pos + 4] = node.arg4.to_bytes(4, "little")
                suffix_off += varint_len(counts[index]) + counts[index] * 4
            buf[slot_base + index * 4: slot_base + index * 4 + 4] = \
                slot.to_bytes(4, "little")
        self._log(0, "[%s:202] hash table size: %u, suffix_map length %u"
                  % (SOURCE_FILE, count, self.suffix_size))
        return bytes(buf[:total])
