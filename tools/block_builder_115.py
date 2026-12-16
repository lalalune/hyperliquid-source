"""Model of the node #115 RocksDB data-block builder.

Transcribed from the target bodies (see the packet
RE-001-block-builder-115 for the verbatim excerpts):

  * 0x6129a00  BlockBuilder::BlockBuilder(int, bool, bool,
               BlockBasedTableOptions::DataBlockIndexType, double)
  * 0x6129b10  BlockBuilder::EstimateSizeAfterKV(Slice, Slice)
  * 0x6129c10  BlockBuilder::Finish()
  * 0x6129f60  BlockBuilder::Reset()
  * 0x612a1b0  BlockBuilder::Add(Slice, Slice, const Slice*)
  * 0x612ca80  DataBlockHashIndexBuilder::Add(Slice, size_t)
  * 0x612cc80  DataBlockHashIndexBuilder::Finish(std::string*)
  * 0x612ce10  DataBlockHashIndexBuilder::Reset() (local helper)
  * 0x612ce90  block trailer word helper (local)
  * 0x61c34a0  rocksdb::Hash(const char*, size_t, uint32_t)

Object layout of BlockBuilder (offsets from `this`):

  +0x00 int32     restart_interval_
  +0x04 uint8     use_delta_encoding_
  +0x05 uint8     use_value_delta_encoding_
  +0x08 string    buffer_
  +0x28 vector    restarts_ (uint32 elements)
  +0x40 uint64    running finished-size estimate; the bodies keep
                  it equal to buffer_.size() + 4*len(restarts_) + 4
  +0x48 int32     counter_ (entries since the last restart)
  +0x4c uint8     finished_
  +0x50 string    last_key_
  +0x70           DataBlockHashIndexBuilder annex:
    +0x70 double  per-entry bucket increment (see below)
    +0x78 double  bucket accumulator
    +0x80 uint8   annex enabled flag
    +0x88 vector  entries, 8-byte records {uint32 hash,
                  uint8 restart_index, 3 uninitialised pad bytes}

Entry encoding written by Add into buffer_:

  varint32(shared) varint32(non_shared) [varint32(value_size)]
  key[shared:] value_bytes

The third varint is present only when use_value_delta_encoding_
is off.  value_bytes is the full value, except when the value
delta form is on and shared > 0, in which case the caller-supplied
value_delta slice is appended verbatim instead (the body reads its
data pointer and size with no null check).

The annex increment is fixed at construction: -1.0 when the index
type argument is not 1 (kDataBlockBinaryAndHash); for type 1 it is
1.0 / ratio when ratio > 0, 4/3 when ratio <= 0, and NaN when the
ratio is NaN (the compare in the body is ordered).  The annex only
acts while its enabled flag is set and the increment is > 0.

Annex Add strips the last 8 bytes off the key (the internal-key
tag), hashes the rest with rocksdb::Hash at seed 0x18d (397), and
records (hash, restart_index).  A restart_index above 0xfd (253)
clears the enabled flag instead and records nothing; the flag is
also the gate for the annex call in Reset, so once cleared the
annex stays inert for the life of the builder.

Finish appends each restart as a raw little-endian uint32, then
(when the annex is live and the projected block size
estimate + num_buckets + 2 does not exceed 0x10000) the annex
bucket array and its uint16 bucket count, and finally the trailer
word: num_restarts, with the top bit set iff the bucket array was
appended.  num_buckets is (uint16)((int32)accumulator | 1) where
the (int32) conversion is the x86 cvttsd2si (truncation, with the
indefinite value 0x80000000 for NaN / out of range).  Bucket b of
the array starts as 0xff (empty); each recorded entry maps to
bucket hash % num_buckets: an empty bucket takes the entry's
restart index byte, a bucket already holding the same byte is
left, and any other occupied bucket degrades to 0xfe.

EstimateSizeAfterKV starts with the running estimate, the full
key size, and the hash allowance ((uint16)((int32)accumulator | 1))
+ 2 when the annex is live. It adds 4 bytes before the restart
interval or 8 at a restart, plus the length of the key size in
seven-bit groups. The value contributes its size and length in
groups. With value delta enabled before a restart, its size is
halved and its length is omitted for one-group keys or a flag of
exactly 1. The size operands, shifts and returned sum are qwords.

Every append the bodies make to buffer_ (and the annex bucket
appends to the same string in Finish) is guarded by the
std::string maximum size 0x3fffffffffffffff: if the remaining
capacity is smaller than the piece about to be appended, the body
throws std::length_error("basic_string::append") before appending
that piece.  The model raises LengthError in the same places.
"""

import math

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1


def _exact_int(value, label, maximum=(1 << 64) - 1, minimum=0):
    if type(value) is bool or type(value) is float or (isinstance(value, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(value) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("value must be exact")
    _exact_str(label, "label")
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
    _exact_int(HASH_MULT, "hash mult")
    _exact_int(HASH_SEED, "hash seed")
    _exact_int(MASK32, "mask32")
    _exact_int(MASK64, "mask64")
    _exact_int(STRING_MAX, "string max")

def _s32(value):
    _exact_int(value, "value")
    value &= MASK32
    return value - (1 << 32) if value >= (1 << 31) else value


def _exact_int(value, label):
    if type(value) is bool or type(value) is float or (isinstance(value, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(value) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("value must be exact")
    _exact_str(label, "label")
    if type(value) is not int:
        raise ValueError(label + " must be an integer")
    return value


STRING_MAX = 0x3FFFFFFFFFFFFFFF
HASH_MULT = 0xC6A4A793
HASH_SEED = 0x18D


class LengthError(Exception):
    """std::length_error as thrown by the target bodies."""

    def __init__(self, message="basic_string::append"):
        _exact_str(message, "message")
        super().__init__(message)
        self.message = message


def encode_varint32(value):
    """The EncodeVarint32 body at 0x61bd410: canonical unsigned
    LEB128 of the low 32 bits, 1 to 5 bytes; returns the bytes."""
    _exact_int(value, "value")
    _exact_tables()
    value &= MASK32
    out = bytearray()
    while value > 0x7F:
        out.append((value & 0xFF) | 0x80)
        value >>= 7
    out.append(value & 0xFF)
    return bytes(out)


def varint32_len(value):
    """Number of bytes encode_varint32 emits."""
    _exact_int(value, "value")
    value &= MASK32
    count = 1
    while value > 0x7F:
        value >>= 7
        count += 1
    return count


def _sign8(byte):
    _exact_int(byte, "byte")
    return byte - 256 if byte >= 128 else byte


def hash32(data, seed):
    """rocksdb::Hash at 0x61c34a0 (seed in edx, length in rsi).

    h = seed ^ (len32 * 0xc6a4a793); per 4-byte group
    h = (h + le32) * 0xc6a4a793, h ^= h >> 16.  The tail bytes
    are added SIGN-extended (movsx): a 3-byte tail adds
    s8(b2) << 16 and s8(b1) << 8 first; any nonzero tail then
    adds s8(b0) and finishes with h *= 0xc6a4a793, h ^= h >> 24.
    A zero tail (length a multiple of 4, including 0) skips the
    final multiply/xor entirely.
    """
    _exact_image_data(data, "data")
    _exact_int(seed, "seed")
    _exact_tables()
    n = len(data)
    h = (seed ^ ((n & MASK32) * HASH_MULT)) & MASK32
    pos = 0
    while n - pos >= 4:
        word = int.from_bytes(data[pos:pos + 4], "little")
        h = (h + word) & MASK32
        h = (h * HASH_MULT) & MASK32
        h ^= h >> 16
        pos += 4
    rem = n - pos
    if rem == 3:
        h = (h + (_sign8(data[pos + 2]) << 16)) & MASK32
    if rem >= 2:
        h = (h + (_sign8(data[pos + 1]) << 8)) & MASK32
    if rem >= 1:
        h = (h + _sign8(data[pos])) & MASK32
        h = (h * HASH_MULT) & MASK32
        h ^= h >> 24
    return h


def _cvttsd2si32(value):
    """x86 cvttsd2si to a 32-bit register: truncation toward
    zero; NaN or out-of-range yields 0x80000000."""
    _exact_float(value, "value")
    if math.isnan(value) or value >= 2147483648.0 or value < -2147483648.0:
        return -2147483648
    return int(value)


def num_buckets(accumulator):
    """(uint16)((int32)accumulator | 1), as computed identically
    by the Finish gate, the annex Finish and Estimate."""
    _exact_float(accumulator, "accumulator")
    return ((_cvttsd2si32(accumulator) | 1) & 0xFFFF)


def trailer_word(num_restarts, flag):
    """The helper at 0x612ce90: num_restarts, with the top bit
    set iff flag == 1 exactly."""
    _exact_int(num_restarts, "num_restarts")
    if type(flag) not in (int, bool):
        raise ValueError("flag must be an exact flag")
    word = num_restarts & MASK32
    if flag == 1:
        word |= 0x80000000
    return word


class _GuardedBuffer:
    """A byte string with the bodies' append guard."""

    def __init__(self):
        self.data = bytearray()

    def append(self, piece):
        _exact_image_data(piece, "piece")
        if STRING_MAX - len(self.data) < len(piece):
            raise LengthError()
        self.data += piece

    def __len__(self):
        return len(self.data)


class HashIndexAnnex:
    """DataBlockHashIndexBuilder (BlockBuilder +0x70)."""

    def __init__(self, increment, enabled):
        _exact_float(increment, "increment")
        if type(enabled) not in (int, bool):
            raise ValueError("enabled must be an exact flag")
        self.increment = increment
        self.accumulator = 0.0
        self.enabled = enabled
        self.entries = []  # list of (hash32, restart_index byte)

    def live(self):
        return self.enabled != 0 and self.increment > 0

    def add(self, user_key, restart_index):
        """0x612ca80.  restart_index is restarts_.size() - 1."""
        _exact_image_data(user_key, "user_key")
        _exact_int(restart_index, "restart_index")
        if restart_index > 0xFD:
            self.enabled = 0
            return
        digest = hash32(user_key, HASH_SEED)
        self.entries.append((digest, restart_index & 0xFF))
        self.accumulator += self.increment

    def finish(self, buffer):
        """0x612cc80: append the bucket array and its uint16
        count to the buffer (each append guarded)."""
        _exact_obj(buffer, "buffer")
        count = num_buckets(self.accumulator)
        buckets = bytearray([0xFF] * count)
        for digest, restart_byte in self.entries:
            slot = digest % count
            current = buckets[slot]
            if current == 0xFF:
                buckets[slot] = restart_byte
            elif current != restart_byte:
                buckets[slot] = 0xFE
        for byte in buckets:
            buffer.append(bytes([byte]))
        buffer.append(count.to_bytes(2, "little"))

    def reset(self):
        """0x612ce10: accumulator zeroed, flag set, entries
        cleared (capacity kept)."""
        self.accumulator = 0.0
        self.enabled = 1
        self.entries = []


class BlockBuilder:
    """The BlockBuilder bodies at 0x6129a00..0x612a4f2."""

    def __init__(self, restart_interval, use_delta, use_value_delta,
                 index_type, ratio):
        _exact_int(restart_interval, "restart_interval")
        if type(use_delta) not in (int, bool):
            raise ValueError("use_delta must be an exact flag")
        if type(use_value_delta) not in (int, bool):
            raise ValueError("use_value_delta must be an exact flag")
        _exact_int(index_type, "index_type")
        _exact_float(ratio, "ratio")
        # restart_interval_ is the int32 at +0x00.
        self.restart_interval = _s32(
            _exact_int(restart_interval, "restart_interval"))
        self.use_delta = use_delta & 0xFF
        self.use_value_delta = use_value_delta & 0xFF
        self.buffer = _GuardedBuffer()
        self.restarts = [0]
        self.estimate = 8
        self.counter = 0
        self.finished = 0
        self.last_key = bytearray()
        # 0x6129aaa compares bpl, the low byte of the saved r8d.
        if (_exact_int(index_type, "index_type") & 0xFF) == 1:
            if ratio > 0:
                increment = 1.0 / ratio
            elif ratio <= 0:
                increment = 4.0 / 3.0
            else:  # NaN: the ordered compare falls through to the divide
                increment = 1.0 / ratio
            self.annex = HashIndexAnnex(increment, 1)
        else:
            self.annex = HashIndexAnnex(-1.0, 0)

    # -- Add (0x612a1b0) -------------------------------------------

    def add(self, key, value, value_delta=None):
        _exact_image_data(key, "key")
        _exact_image_data(value, "value")
        if value_delta is not None:
            _exact_image_data(value_delta, "value_delta")
        size_at_entry = len(self.buffer)
        if self.counter >= self.restart_interval:
            self.restarts.append(size_at_entry & MASK32)
            self.estimate += 4
            self.counter = 0
            shared = 0
        elif self.use_delta:
            limit = min(len(self.last_key), len(key))
            shared = 0
            while shared < limit and self.last_key[shared] == key[shared]:
                shared += 1
        else:
            shared = 0
        non_shared = len(key) - shared
        if self.use_value_delta:
            header = (encode_varint32(shared)
                      + encode_varint32(non_shared))
        else:
            header = (encode_varint32(shared)
                      + encode_varint32(non_shared)
                      + encode_varint32(len(value)))
        self.buffer.append(header)
        self.buffer.append(key[shared:])
        if shared > 0 and self.use_value_delta:
            if value_delta is None:
                raise ValueError("body dereferences the delta slice "
                                 "with no null check")
            self.buffer.append(value_delta)
        else:
            self.buffer.append(value)
        if self.annex.live():
            user_key = key[:len(key) - 8]
            self.annex.add(user_key, len(self.restarts) - 1)
        self.counter = _s32(self.counter + 1)
        self.estimate += len(self.buffer) - size_at_entry
        if self.use_delta:
            self.last_key = bytearray(key)

    # -- Finish (0x6129c10) ----------------------------------------

    def finish(self):
        for restart in self.restarts:
            self.buffer.append((restart & MASK32).to_bytes(4, "little"))
        flag = 0
        if self.annex.live():
            count = num_buckets(self.annex.accumulator)
            if self.estimate + count + 2 <= 0x10000:
                self.annex.finish(self.buffer)
                flag = 1
        word = trailer_word(len(self.restarts), flag)
        self.buffer.append(word.to_bytes(4, "little"))
        self.finished = 1
        return bytes(self.buffer.data)

    # -- Reset (0x6129f60) -----------------------------------------

    def reset(self):
        self.buffer = _GuardedBuffer()
        if not self.restarts:
            self.restarts = [0]
        elif len(self.restarts) > 1:
            self.restarts = self.restarts[:1]
        self.estimate = 8
        self.counter = 0
        self.finished = 0
        self.last_key = bytearray()
        if self.annex.live():
            self.annex.reset()

    # -- EstimateSizeAfterKV (0x6129b10) ---------------------------

    def estimate_after_kv(self, key_size, value_size):
        _exact_int(key_size, "key_size")
        _exact_int(value_size, "value_size")
        # Slice sizes are qwords.
        key_size = _exact_int(key_size, "key_size") & MASK64
        value_size = _exact_int(value_size, "value_size") & MASK64
        total = self.estimate + key_size
        if self.annex.live():
            total += num_buckets(self.annex.accumulator) + 2
        # Both length loops shift qwords (0x6129b88, 0x6129bb0).
        # The entry encoder itself still works on 32-bit lengths.
        key_groups = max(1, (key_size.bit_length() + 6) // 7)
        value_groups = max(1, (value_size.bit_length() + 6) // 7)
        continuing = self.counter < self.restart_interval
        total += key_groups + (4 if continuing else 8)
        if self.use_value_delta and continuing:
            total += value_size >> 1
            # 0x6129bfb returns directly for a one-byte key length.
            # The longer loop checks the flag against exactly one.
            if key_size <= 0x7F or self.use_value_delta == 1:
                return total & MASK64
        else:
            total += value_size
        return (total + value_groups) & MASK64
