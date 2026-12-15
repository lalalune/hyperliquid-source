"""Node #115 StatisticsImpl construction — literal model.

Covers the ctor 0x6071a00, its cold cleanup partition 0x6071952, the
shard-store builder 0x60716d0, the HistogramImpl record-init trio
0x606b020/0x606b080/0x606b0c0 (re-shipped from open PR #3371), the
aligned allocator 0x60d5d50, the free wrapper 0x60d5db0, the
shard-store destroyer 0x606fd30, the no-op record dtor 0x5d89570 and
the mutex wrappers 0x60d50c0/0x60d5170.

Every constant below is read off the verbatim excerpts in
research/work-items/RE-001-statistics-impl-ctor-115/. Names in
quotes are inferences; the typeinfo strings are verbatim from the
binary: the record class is rocksdb::HistogramImpl
("N7rocksdb13HistogramImplE") and the outer class is
rocksdb::StatisticsImpl ("N7rocksdb14StatisticsImplE").

Shard-store layout (builder 0x60716d0):
- out+0x00 = records base (alloc+0x40), out+0x08 = bucket exponent.
- bucket count = 1 << exponent; exponent is 3 when ncpu <= 8, else
  the smallest e >= 4 with (1 << e) >= ncpu.
- allocation size = count * 0xce40 + 0x40, via posix_memalign(64);
  count > 0x9ee009ee009e throws bad_array_new_length.
- each shard is 0xce40 bytes: a 0x598-byte zeroed header, then 53
  records of 0x3c8 bytes (shard+0x598 .. shard+0xce00), then a
  0x40-byte untouched tail (shard+0xce00 .. shard+0xce40).
- the bucket count is stored at alloc+0x38 (read back by the
  destroyer as *(base-8)).

Per-record init (builder, for each of the 53 records per shard):
- *(rec) = 0x64d2b80 (HistogramImpl vtable); call 0x606b080(rec+8),
  which writes rec+0x398 then tail-jumps to shared init
  0x606b020(rec+8); zero rec+0x3c0 and rec+0x3a0..0x3b0; call
  0x606b0c0(rec), which locks the mutex at rec+0x3a0, calls shared
  init again, and unlocks. Shared init runs twice per record.

The builder's old-store release is DEAD CODE: the entry zeroes
*out (0x60716e2) before the release test at 0x60717fa reads *out,
so the test always sees 0. The destroyer 0x606fd30 is only live
from the ctor cleanup partition (0x60719b9); the builder's unwind
call at 0x6071904 is dead for the same reason.
"""

MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1

SHARD_STRIDE = 0xCE40
RECORD_STRIDE = 0x3C8
RECORDS_PER_SHARD = 53
SHARD_HEADER = 0x598
SHARD_TAIL = 0x40
BUCKET_STRIDE = 0x28
BUCKET_ARRAY_BASE = 0x30
BUCKET_COUNT_FIELD = 0x398
RECORD_MUTEX = 0x3A0
OVERFLOW_GUARD = 0x9EE009EE009E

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
    _exact_int(BASE_VTABLE, "base vtable", 1 << 512, -(1 << 512))
    _exact_int(BUCKET_ARRAY_BASE, "bucket array base", 1 << 512, -(1 << 512))
    _exact_int(BUCKET_COUNT_FIELD, "bucket count field", 1 << 512, -(1 << 512))
    _exact_int(BUCKET_STRIDE, "bucket stride", 1 << 512, -(1 << 512))
    _exact_str(CTOR_RECORD_NAME, "ctor record name")
    _exact_int(HISTOGRAM_VTABLE, "histogram vtable", 1 << 512, -(1 << 512))
    _exact_int(MASK32, "mask32", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(NOOP_DTOR, "noop dtor", 1 << 512, -(1 << 512))
    _exact_int(OVERFLOW_GUARD, "overflow guard", 1 << 512, -(1 << 512))
    _exact_int(RECORDS_PER_SHARD, "records per shard", 1 << 512, -(1 << 512))
    _exact_int(RECORD_MUTEX, "record mutex", 1 << 512, -(1 << 512))
    _exact_int(RECORD_STRIDE, "record stride", 1 << 512, -(1 << 512))
    _exact_int(SHARD_HEADER, "shard header", 1 << 512, -(1 << 512))
    _exact_int(SHARD_STRIDE, "shard stride", 1 << 512, -(1 << 512))
    _exact_int(SHARD_TAIL, "shard tail", 1 << 512, -(1 << 512))
    _exact_int(STATISTICS_VTABLE, "statistics vtable", 1 << 512, -(1 << 512))

def _exact(value, name, mask=MASK64):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    # A native field read exactly: bool/float spellings never alias.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


HISTOGRAM_VTABLE = 0x64D2B80
STATISTICS_VTABLE = 0x64D2D88
BASE_VTABLE = 0x64D3430
NOOP_DTOR = 0x5D89570
CTOR_RECORD_NAME = "StatisticsOptions"


def bucket_exponent(ncpu):
    """Exponent e: 3 when ncpu <= 8, else smallest e >= 4 with (1<<e) >= ncpu."""
    _exact_int(ncpu, "ncpu", 1 << 512, -(1 << 512))
    _exact_tables()
    ncpu = _exact(ncpu, "ncpu")
    if ncpu <= 8:
        return 3
    e = 4
    while (1 << e) < ncpu:
        e += 1
    return e


def bucket_count(ncpu):
    """Shard count: 1 << bucket_exponent(ncpu)."""
    _exact_int(ncpu, "ncpu", 1 << 512, -(1 << 512))
    return 1 << bucket_exponent(ncpu)


def alloc_size(count):
    """Allocation size: count * 0xce40 + 0x40."""
    _exact_int(count, "count", 1 << 512, -(1 << 512))
    return _exact(count, "count") * SHARD_STRIDE + 0x40


def alloc_size_overflows(count):
    """True when the builder throws bad_array_new_length."""
    _exact_int(count, "count", 1 << 512, -(1 << 512))
    return _exact(count, "count") > OVERFLOW_GUARD


def shard_record_addresses(records_base, count):
    """Record addresses in build order: shard by shard, low to high."""
    _exact_int(records_base, "records_base", 1 << 512, -(1 << 512))
    _exact_int(count, "count", 1 << 512, -(1 << 512))
    count = _exact(count, "count")
    records_base = _exact(records_base, "records base")
    out = []
    for shard in range(count):
        base = (records_base + shard * SHARD_STRIDE) & MASK64
        for i in range(RECORDS_PER_SHARD):
            out.append((base + SHARD_HEADER + i * RECORD_STRIDE) & MASK64)
    return out


def destroy_order(records_base, count):
    """Record addresses in destroyer order: shards last to first,
    records within a shard from shard+0xca38 down to shard+0x598."""
    _exact_int(records_base, "records_base", 1 << 512, -(1 << 512))
    _exact_int(count, "count", 1 << 512, -(1 << 512))
    count = _exact(count, "count")
    records_base = _exact(records_base, "records base")
    out = []
    for shard in reversed(range(count)):
        base = (records_base + shard * SHARD_STRIDE) & MASK64
        for i in range(RECORDS_PER_SHARD):
            out.append((base + 0xCA38 - i * RECORD_STRIDE) & MASK64)
    return out


def builder_release_reachable():
    """False: the entry zeroes *out before the release test reads it."""
    _exact_tables()
    return False


def shared_init_writes(min_ptr, bucket_count_value):
    """(offset relative to rec, value) writes of shared init 0x606b020.

    min_ptr is the runtime global *(0x6505d38); bucket_count_value is
    the runtime rec+0x398 value written by 0x606b080. The bucket loop
    zeroes the first qword of each bucket at rec+0x30 + i*0x28.
    """
    _exact_int(min_ptr, "min_ptr", 1 << 512, -(1 << 512))
    _exact_int(bucket_count_value, "bucket_count_value", 1 << 512, -(1 << 512))
    bucket_count_value = _exact(bucket_count_value, "bucket count")
    writes = [
        (0x08, _exact(min_ptr, "min pointer")),
        (0x10, 0),
        (0x18, 0),
        (0x20, 0),
        (0x28, 0),
    ]
    for i in range(bucket_count_value):
        writes.append((BUCKET_ARRAY_BASE + i * BUCKET_STRIDE, 0))
    return writes


def bucket_array_end(bucket_count_value):
    """End offset of the bucket array (must stay <= the mutex at +0x3a0)."""
    _exact_int(bucket_count_value, "bucket_count_value", 1 << 512, -(1 << 512))
    return BUCKET_ARRAY_BASE + _exact(
        bucket_count_value, "bucket count") * BUCKET_STRIDE


def bucket_array_fits(bucket_count_value):
    _exact_int(bucket_count_value, "bucket_count_value", 1 << 512, -(1 << 512))
    return bucket_array_end(bucket_count_value) <= RECORD_MUTEX


def bucket_count_value(global_begin, global_end):
    """0x606b080: (end - begin) >> 3 for the runtime globals."""
    _exact_int(global_begin, "global_begin", 1 << 512, -(1 << 512))
    _exact_int(global_end, "global_end", 1 << 512, -(1 << 512))
    diff = (_exact(global_end, "global end")
            - _exact(global_begin, "global begin")) & MASK64
    if diff >= (1 << 63):
        diff -= 1 << 64
    return diff >> 3


def ctor_fields(moved_clock, moved_stats):
    """(offset, value) writes of the ctor 0x6071a00, in order."""
    _exact_int(moved_clock, "moved_clock", 1 << 512, -(1 << 512))
    _exact_int(moved_stats, "moved_stats", 1 << 512, -(1 << 512))
    return [
        (0x00, STATISTICS_VTABLE),
        (0x20, 3),  # level byte (single byte write)
        (0x08, 0),
        (0x10, 0),
        (0x18, 0),
        (0x30, 0),
        (0x28, moved_clock),
        (0x30, moved_stats),
    ]


def ctor_record_name():
    """The 17-byte name the ctor appends via options_record_append."""
    _exact_tables()
    return CTOR_RECORD_NAME


def mutex_ok(return_code):
    """pthread init/destroy wrappers accept 0, 16 and 110, else abort.

    0x60d50e1/0x60d518e test $0xffffffef,%eax then cmp $0x6e,%eax:
    the pthread return code is read at dword width, so bits above
    bit 31 never reach the comparison.
    """
    _exact_int(return_code, "return_code", 1 << 512, -(1 << 512))
    return _exact(return_code, "return code", MASK32) in (0, 16, 110)


def allocator_return(posix_error, out_ptr):
    """0x60d5d50: the aligned pointer on success, else NULL.

    0x60d5d89 tests %eax,%eax: the posix_memalign return code is
    read at dword width, so bits above bit 31 never reach the test.
    """
    _exact_int(posix_error, "posix_error", 1 << 512, -(1 << 512))
    _exact_int(out_ptr, "out_ptr", 1 << 512, -(1 << 512))
    return out_ptr if _exact(posix_error, "posix error", MASK32) == 0 else None


def destroyer_skips(slot0):
    """0x606fd30 skips the call when slot 0 is the no-op dtor.

    0x606fd5a/0x606fd5e load the vtable pointer and slot 0 as
    qwords (mov (%r12),%rax; mov (%rax),%rax) and 0x606fd61
    compares the full %rax against *(GOT 0x64ed2b8), which the
    RELATIVE entry resolves to 0x5d89570: the slot is read at
    qword width, so bits above bit 63 never reach the comparison.
    """
    _exact_int(slot0, "slot0", 1 << 512, -(1 << 512))
    return _exact(slot0, "slot 0") == NOOP_DTOR
