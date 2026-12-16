"""Python model of node #115 DBOptions+0x220 = log_readahead_size.

Pinned by research/work-items/RE-001-dboptions-log-readahead-size-115/:
  - DBOptions::DBOptions() 0x60b2db0..0x60b3154 (default ctor)
  - DBOptions::DBOptions(const DBOptions&) 0x5d38750..0x5d38da5
  - DBOptions::DBOptions(const Options&) 0x60b3280..0x60b3b87
  - DBOptions::operator= 0x60c3480..0x60c3af4
  - ImmutableDBOptions::ImmutableDBOptions(const DBOptions&) 0x60a3b60..0x60a4363
  - ImmutableDBOptions copy ctor 0x5da6bc0..0x5da7600
  - BuildDBOptions 0x60c2e20..0x60c3477
  - __static_initialization_and_destruction_0v 0x60aa2b0..0x60b1d78
    (the DBOptions OptionTypeInfo name -> offset map)
  - DBOptionsConfigurable ctor 0x60a47f0..0x60a636b
  - ConfigOptions::ConfigOptions() 0x60bb890..0x60bb932
  - PersistRocksDBOptions (outer) 0x60d4a00..0x60d4b7e
  - PersistRocksDBOptions (inner) 0x60d2820..0x60d49d3
  - RocksDBOptionsParser::VerifyRocksDBOptionsFromFile 0x60d13a0..0x60d24ea
  - RocksDBOptionsParser::Parse 0x60cfb60..0x60d1354

The field: DBOptions+0x220, size_t, default 0, is
rocksdb::DBOptions::log_readahead_size (v8.1.1 include/rocksdb/options.h
L2389-2399): "The number of bytes to prefetch when reading the log...
If 0, then the prefetching is disabled."

Layout pinned for the DBOptions tail (+0x210..+0x290), defaults from the
default ctor, names from the v8.1.1 header in declaration order:
  +0x218  wal_compression (1 byte, 0 = kNoCompression)
  +0x219  atomic_flush (bool, false)
  +0x21a  avoid_unnecessary_blocking_io (bool, false)
  +0x21b  write_dbid_to_manifest (bool, false per header) -- OPEN UNKNOWN:
          the default ctor never stores it and no code in the binary reads
          DBOptions+0x21b, so it is modelled as unwritten/unread.
  +0x220  log_readahead_size (size_t, 0)
  +0x228  file_checksum_gen_factory (shared_ptr, null)
  +0x238  best_efforts_recovery (bool, false)
  +0x23c  max_bgerror_resume_count (int, INT_MAX)
  +0x240  bgerror_resume_retry_interval (u64, 1000000)
  +0x248  allow_data_in_errors (bool, false)
  +0x250  db_host_id (std::string, "__hostname__")
  +0x270  checksum_handoff_file_types (FileTypeSet, empty)
  +0x278  compaction_service (shared_ptr, null)
  +0x288  lowest_used_cache_tier (u8, 1 = kNonVolatileBlockTier)
  +0x289  enforce_single_del_contracts (bool, true)

ImmutableDBOptions compacts the tail (the ctor copies DBOptions+0x220 to
ImmutableDBOptions+0x1a0):
  +0x1a0  log_readahead_size (from DBOptions+0x220)
  +0x1b8  best_efforts_recovery (from DBOptions+0x238)
  +0x1bc  max_bgerror_resume_count (from DBOptions+0x23c)
  +0x1c0  bgerror_resume_retry_interval (from DBOptions+0x240)
  +0x1c8  allow_data_in_errors (from DBOptions+0x248)
  +0x1d0  db_host_id (from DBOptions+0x250)
  +0x1f0  checksum_handoff_file_types (from DBOptions+0x270)
  +0x1f8  lowest_used_cache_tier (from DBOptions+0x288 byte)
  +0x228  compaction_service (from DBOptions+0x278)
  +0x238  enforce_single_del_contracts (from DBOptions+0x289 byte)
  +0x197  packed bools: wal_compression, atomic_flush,
          persist_stats_to_disk (DBOptions+0x138), avoid_unnecessary_blocking_io
  +0x158  packed bools: enable_thread_tracking (DBOptions+0x1c0),
          enable_pipelined_write (+0x1d0), unordered_write (+0x1d1),
          allow_concurrent_memtable_write (+0x1d2)
  +0x15c  enable_write_thread_adaptive_yield (DBOptions+0x1d3)

The model keeps observations, inferred names and unknowns separate: the
+0x21b slot and the three OptionTypeInfo offsets that do not match the
ImmutableDBOptions layout are recorded under OPEN_UNKNOWNS, not as facts.
"""

LOG_READAHEAD_SIZE_OFFSET = 0x220
LOG_READAHEAD_SIZE_IMMUTABLE_OFFSET = 0x1A0
LOG_READAHEAD_SIZE_DEFAULT = 0

INT_MAX = 0x7FFFFFFF
BGERROR_RESUME_RETRY_INTERVAL_DEFAULT = 1000000
DB_HOST_ID_DEFAULT = "__hostname__"
LOWEST_USED_CACHE_TIER_DEFAULT = 1  # CacheTier::kNonVolatileBlockTier
ENFORCE_SINGLE_DEL_CONTRACTS_DEFAULT = True

# ConfigOptions (0x60bb890 ctor; names resolved by this work item, #4108
# left +0x2c/+0x30 open): +0x2c sanity_level (u8, 0xff =
# kSanityLevelExactMatch), +0x30 file_readahead_size (size_t, 0x80000).
CONFIGOPTIONS_SANITY_LEVEL_DEFAULT = 0xFF
CONFIGOPTIONS_FILE_READAHEAD_SIZE_DEFAULT = 0x80000
CONFIGOPTIONS_SIZE_BYTES = 0x50
PERSIST_DELIMITER = "\n  "

# OptionTypeInfo name -> offset entries from the static initializer
# (__static_initialization_and_destruction_0v 0x60aa2b0). The three tail
# immutable entries match the ImmutableDBOptions ctor exactly; the other
# three are recorded as observed (see OPEN_UNKNOWNS).
OPTION_TYPE_INFO = {
    "log_readahead_size": 0x1A0,
    "best_efforts_recovery": 0x1B8,
    "max_bgerror_resume_count": 0x1BC,
    "avoid_unnecessary_blocking_io": 0x198,
    "write_dbid_to_manifest": 0x19A,
    "max_open_files": 0x40,
}

# DBOptionsConfigurable embeds a DBOptions at +0x2d8 and an
# ImmutableDBOptions at +0x98 (ctor 0x60a47f0: lea 0x2d8(%rbx) for the
# copy ctor call, lea 0x98(%rbx) for the ImmutableDBOptions ctor call).
CONFIGURABLE_DBOFFSET = 0x2D8
CONFIGURABLE_IMMUTABLE_OFFSET = 0x98

# The DBOptions+0x21b slot: declared write_dbid_to_manifest in the v8.1.1
# header, but the default ctor never stores it and the only 0x21b(%reg)
# hit binary-wide is a negative stack slot (-0x21b(%rbp)). No function
# reads DBOptions+0x21b.
NO_READ_SITES_21B = True
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
MASK8 = (1 << 8) - 1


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
    _exact_int(BGERROR_RESUME_RETRY_INTERVAL_DEFAULT, "bgerror resume retry interval default", 1 << 512, -(1 << 512))
    _exact_int(CONFIGOPTIONS_FILE_READAHEAD_SIZE_DEFAULT, "configoptions file readahead size default", 1 << 512, -(1 << 512))
    _exact_int(CONFIGOPTIONS_SANITY_LEVEL_DEFAULT, "configoptions sanity level default", 1 << 512, -(1 << 512))
    _exact_int(CONFIGOPTIONS_SIZE_BYTES, "configoptions size bytes", 1 << 512, -(1 << 512))
    _exact_int(CONFIGURABLE_DBOFFSET, "configurable dboffset", 1 << 512, -(1 << 512))
    _exact_int(CONFIGURABLE_IMMUTABLE_OFFSET, "configurable immutable offset", 1 << 512, -(1 << 512))
    _exact_str(DB_HOST_ID_DEFAULT, "db host id default")
    _exact_bool(ENFORCE_SINGLE_DEL_CONTRACTS_DEFAULT, "enforce single del contracts default")
    _exact_int(INT_MAX, "int max", 1 << 512, -(1 << 512))
    _exact_int(LOG_READAHEAD_SIZE_DEFAULT, "log readahead size default", 1 << 512, -(1 << 512))
    _exact_int(LOG_READAHEAD_SIZE_IMMUTABLE_OFFSET, "log readahead size immutable offset", 1 << 512, -(1 << 512))
    _exact_int(LOG_READAHEAD_SIZE_OFFSET, "log readahead size offset", 1 << 512, -(1 << 512))
    _exact_int(LOWEST_USED_CACHE_TIER_DEFAULT, "lowest used cache tier default", 1 << 512, -(1 << 512))
    _exact_int(MASK32, "mask32", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(MASK8, "mask8", 1 << 512, -(1 << 512))
    _exact_bool(NO_READ_SITES_21B, "no read sites 21b")
    _exact_list(OPEN_UNKNOWNS, "open unknowns")
    _exact_pinned(OPEN_UNKNOWNS, "open unknowns")
    _exact_dict(OPTION_TYPE_INFO, "option type info")
    _exact_pinned(OPTION_TYPE_INFO, "option type info")
    _exact_str(PERSIST_DELIMITER, "persist delimiter")

def _qword(value, label):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(label, "label")
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % label)
    return value & MASK64


def _byte(value, label):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(label, "label")
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % label)
    return value & MASK8


def _bool_byte(value, label):
    if type(value) not in (bool, int):
        raise ValueError("value must be an exact flag byte")
    _exact_str(label, "label")
    if type(value) is bool:
        return value
    return _byte(value, label) != 0


def _signed_dword(value, label):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(label, "label")
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % label)
    value &= MASK32
    return value - (1 << 32) if value >= (1 << 31) else value


def _tail_values(src):
    _exact_obj(src, "src")
    return {
        "wal_compression": _byte(src.wal_compression, "wal_compression"),
        "atomic_flush": _bool_byte(src.atomic_flush, "atomic_flush"),
        "avoid_unnecessary_blocking_io": _bool_byte(
            src.avoid_unnecessary_blocking_io,
            "avoid_unnecessary_blocking_io"),
        "log_readahead_size": _qword(src.log_readahead_size,
                                     "log_readahead_size"),
        "best_efforts_recovery": _bool_byte(src.best_efforts_recovery,
                                            "best_efforts_recovery"),
        "max_bgerror_resume_count": _signed_dword(
            src.max_bgerror_resume_count, "max_bgerror_resume_count"),
        "bgerror_resume_retry_interval": _qword(
            src.bgerror_resume_retry_interval,
            "bgerror_resume_retry_interval"),
        "allow_data_in_errors": _bool_byte(src.allow_data_in_errors,
                                           "allow_data_in_errors"),
        "lowest_used_cache_tier": _byte(src.lowest_used_cache_tier,
                                        "lowest_used_cache_tier"),
        "enforce_single_del_contracts": _bool_byte(
            src.enforce_single_del_contracts,
            "enforce_single_del_contracts"),
        "persist_stats_to_disk": _bool_byte(src.persist_stats_to_disk,
                                            "persist_stats_to_disk"),
        "enable_thread_tracking": _bool_byte(src.enable_thread_tracking,
                                             "enable_thread_tracking"),
        "enable_pipelined_write": _bool_byte(src.enable_pipelined_write,
                                             "enable_pipelined_write"),
        "unordered_write": _bool_byte(src.unordered_write,
                                      "unordered_write"),
        "allow_concurrent_memtable_write": _bool_byte(
            src.allow_concurrent_memtable_write,
            "allow_concurrent_memtable_write"),
        "enable_write_thread_adaptive_yield": _bool_byte(
            src.enable_write_thread_adaptive_yield,
            "enable_write_thread_adaptive_yield"),
    }


OPEN_UNKNOWNS = [
    "DBOptions+0x21b (write_dbid_to_manifest per the v8.1.1 header): never "
    "stored by the default ctor, never read by any code in the binary.",
    "OptionTypeInfo offset for avoid_unnecessary_blocking_io is 0x198, but "
    "the ImmutableDBOptions ctor packs avoid at +0x19a (with "
    "persist_stats_to_disk at +0x199 and atomic_flush at +0x198).",
    "OptionTypeInfo offset for write_dbid_to_manifest is 0x19a, but the "
    "ImmutableDBOptions ctor never reads DBOptions+0x21b and BuildDBOptions "
    "does not copy the field at all.",
    "OptionTypeInfo offset for max_open_files is 0x40, but max_open_files "
    "is mutable: BuildDBOptions takes it from MutableDBOptions, and the "
    "ImmutableDBOptions ctor stores info_log_level at +0x40 instead.",
]


class DBOptions:
    """A rocksdb::DBOptions, modelled over the pinned tail region.

    Only the tail (+0x218..+0x290) is modelled in full; the rest of the
    struct is represented by the fields the behaviour touches.
    """

    def __init__(self):
        # Default ctor 0x60b2db0: mov %si,0x218(%rbx) (wal_compression,
        # atomic_flush both 0); movb $0,0x21a(%rbx) (avoid); movq $0,
        # 0x220(%rbx) (log_readahead_size); movups xmm0,0x228(%rbx)
        # (file_checksum_gen_factory null); movb $0,0x238(%rbx)
        # (best_efforts_recovery); movl $0x7fffffff,0x23c(%rbx);
        # movq $0xf4240,0x240(%rbx); movb $0,0x248(%rbx);
        # db_host_id string from the GOT slot 0x64fee88 -> "__hostname__";
        # mov %ax,0x101... (lowest_used_cache_tier=1,
        # enforce_single_del_contracts=true at +0x288/+0x289).
        # +0x21b is never stored.
        self.wal_compression = 0
        self.atomic_flush = False
        self.avoid_unnecessary_blocking_io = False
        self.write_dbid_to_manifest = None  # unwritten by the ctor
        self.log_readahead_size = LOG_READAHEAD_SIZE_DEFAULT
        self.file_checksum_gen_factory = None
        self.best_efforts_recovery = False
        self.max_bgerror_resume_count = INT_MAX
        self.bgerror_resume_retry_interval = BGERROR_RESUME_RETRY_INTERVAL_DEFAULT
        self.allow_data_in_errors = False
        self.db_host_id = DB_HOST_ID_DEFAULT
        self.checksum_handoff_file_types = frozenset()
        self.compaction_service = None
        self.lowest_used_cache_tier = LOWEST_USED_CACHE_TIER_DEFAULT
        self.enforce_single_del_contracts = ENFORCE_SINGLE_DEL_CONTRACTS_DEFAULT
        # Fields the ImmutableDBOptions pack reads (defaults per header).
        self.persist_stats_to_disk = False  # DBOptions+0x138
        self.enable_thread_tracking = False  # DBOptions+0x1c0
        self.enable_pipelined_write = False  # DBOptions+0x1d0
        self.unordered_write = False  # DBOptions+0x1d1
        self.allow_concurrent_memtable_write = False  # DBOptions+0x1d2
        self.enable_write_thread_adaptive_yield = False  # DBOptions+0x1d3

    def copy(self):
        """DBOptions copy ctor 0x5d38750: mov 0x220(%rbp),%rax then
        mov %rax,0x220(%rbx) -- the field is copied verbatim."""
        other = DBOptions.__new__(DBOptions)
        other.__dict__.update(self.__dict__)
        other.__dict__.update(_tail_values(self))
        return other

    @classmethod
    def from_options(cls, options):
        """DBOptions(const Options&) 0x60b3280: same verbatim +0x220 copy."""
        if type(cls) is bool or type(cls) is float or (isinstance(cls, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cls) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("cls must be exact")
        _exact_obj(options, "options")
        return options.db_options.copy()

    def assign(self, other):
        """DBOptions::operator= 0x60c3480: copies +0x220 verbatim."""
        _exact_obj(other, "other")
        tail = _tail_values(other)
        self.__dict__.update(other.__dict__)
        self.__dict__.update(tail)
        return self


class Options:
    """A rocksdb::Options (DBOptions + ColumnFamilyOptions)."""

    def __init__(self, db_options=None):
        if db_options is not None:
            _exact_obj(db_options, "db_options")
        self.db_options = db_options if db_options is not None else DBOptions()


class ImmutableDBOptions:
    """A rocksdb::ImmutableDBOptions, modelled over the compacted tail.

    The ctor 0x60a3b60 compacts the DBOptions tail into the packed layout;
    the copy ctor 0x5da6bc0 copies +0x1a0 to +0x1a0 verbatim.
    """

    def __init__(self, db_options=None):
        if db_options is not None:
            _exact_obj(db_options, "db_options")
        if db_options is None:
            db_options = DBOptions()
        # mov 0x220(%rbp),%rax; mov %rax,0x1a0(%rbx)
        tail = _tail_values(db_options)
        self.log_readahead_size = tail["log_readahead_size"]
        self.best_efforts_recovery = tail["best_efforts_recovery"]
        self.max_bgerror_resume_count = tail["max_bgerror_resume_count"]
        self.bgerror_resume_retry_interval = tail[
            "bgerror_resume_retry_interval"]
        self.allow_data_in_errors = tail["allow_data_in_errors"]
        self.db_host_id = db_options.db_host_id
        self.checksum_handoff_file_types = db_options.checksum_handoff_file_types
        self.compaction_service = db_options.compaction_service
        self.lowest_used_cache_tier = tail["lowest_used_cache_tier"]
        self.enforce_single_del_contracts = tail[
            "enforce_single_del_contracts"]
        # Packed bool groups, in destination order (LE byte order):
        # +0x197 = wal_compression, atomic_flush, persist_stats_to_disk,
        #   avoid_unnecessary_blocking_io
        self.pack_197 = (tail["wal_compression"],
                         tail["atomic_flush"],
                         tail["persist_stats_to_disk"],
                         tail["avoid_unnecessary_blocking_io"])
        # +0x158 = enable_thread_tracking, enable_pipelined_write,
        #   unordered_write, allow_concurrent_memtable_write; +0x15c =
        #   enable_write_thread_adaptive_yield
        self.pack_158 = (tail["enable_thread_tracking"],
                         tail["enable_pipelined_write"],
                         tail["unordered_write"],
                         tail["allow_concurrent_memtable_write"])
        self.pack_15c = tail["enable_write_thread_adaptive_yield"]

    def copy(self):
        """ImmutableDBOptions copy ctor 0x5da6bc0: +0x1a0 -> +0x1a0."""
        other = ImmutableDBOptions.__new__(ImmutableDBOptions)
        other.__dict__.update(self.__dict__)
        other.log_readahead_size = _qword(self.log_readahead_size,
                                          "log_readahead_size")
        other.best_efforts_recovery = _bool_byte(
            self.best_efforts_recovery, "best_efforts_recovery")
        other.max_bgerror_resume_count = _signed_dword(
            self.max_bgerror_resume_count, "max_bgerror_resume_count")
        other.bgerror_resume_retry_interval = _qword(
            self.bgerror_resume_retry_interval,
            "bgerror_resume_retry_interval")
        other.allow_data_in_errors = _bool_byte(
            self.allow_data_in_errors, "allow_data_in_errors")
        other.lowest_used_cache_tier = _byte(
            self.lowest_used_cache_tier, "lowest_used_cache_tier")
        other.enforce_single_del_contracts = _bool_byte(
            self.enforce_single_del_contracts,
            "enforce_single_del_contracts")
        other.pack_197 = (_byte(self.pack_197[0], "wal_compression"),
                          _bool_byte(self.pack_197[1], "atomic_flush"),
                          _bool_byte(self.pack_197[2],
                                     "persist_stats_to_disk"),
                          _bool_byte(self.pack_197[3],
                                     "avoid_unnecessary_blocking_io"))
        other.pack_158 = tuple(
            _bool_byte(value, "packed bool") for value in self.pack_158)
        other.pack_15c = _bool_byte(
            self.pack_15c, "enable_write_thread_adaptive_yield")
        return other


class MutableDBOptions:
    """The mutable subset (only max_open_files is modelled: it is the
    field BuildDBOptions takes from here, not from ImmutableDBOptions)."""

    def __init__(self, max_open_files=-1):
        _exact_int(max_open_files, "max_open_files", 1 << 512, -(1 << 512))
        self.max_open_files = max_open_files


def build_db_options(immutable, mutable):
    """rocksdb::BuildDBOptions 0x60c2e20 (options_helper.cc L319):
    options.log_readahead_size = immutable_db_options.log_readahead_size;
    options.max_open_files = mutable_db_options.max_open_files."""
    _exact_obj(immutable, "immutable")
    _exact_obj(mutable, "mutable")
    out = DBOptions()
    out.log_readahead_size = _qword(immutable.log_readahead_size,
                                    "log_readahead_size")
    out.max_open_files = mutable.max_open_files
    return out


class ConfigOptions:
    """A rocksdb::ConfigOptions (0x60bb890 ctor), with the +0x2c/+0x30
    names resolved by this work item (see #4108 for the rest)."""

    def __init__(self):
        self.flag0, self.flag1, self.flag2, self.flag3 = 0, 1, 1, 1
        self.invoke_prepare_options = True  # +0x03, default 1
        self.delimiter = ";"  # +0x08
        self.depth = 0  # +0x28
        self.sanity_level = CONFIGOPTIONS_SANITY_LEVEL_DEFAULT  # +0x2c
        self.file_readahead_size = CONFIGOPTIONS_FILE_READAHEAD_SIZE_DEFAULT  # +0x30
        self.env = "Env::Default()"
        self.registry = "ObjectRegistry::NewInstance()"


class DBOptionsConfigurable:
    """The Configurable view (ctor 0x60a47f0): embeds a DBOptions at
    +0x2d8 (copy-constructed from the input) and an ImmutableDBOptions at
    +0x98 (constructed from the same input)."""

    def __init__(self, db_options):
        if db_options is not None:
            _exact_obj(db_options, "db_options")
        self.db_options = db_options.copy()  # +0x2d8, copy ctor 0x5d38750
        self.immutable = ImmutableDBOptions(db_options)  # +0x98


def option_type_info_offset(name):
    """The static initializer's OptionTypeInfo offset for a DBOptions
    field name (ImmutableDBOptions-relative for the immutable fields)."""
    _exact_str(name, "name")
    _exact_tables()
    if name not in OPTION_TYPE_INFO:
        raise KeyError("no OptionTypeInfo entry for " + name)
    return OPTION_TYPE_INFO[name]


def persist_outer(db_options):
    """PersistRocksDBOptions (outer) 0x60d4a00, options_parser.cc L67-97:
    ConfigOptions defaults, delimiter "\\n  ", invoke_prepare_options 0,
    and -- only when db_opt.log_readahead_size > 0 --
    config_options.file_readahead_size = db_opt.log_readahead_size."""
    _exact_obj(db_options, "db_options")
    _exact_tables()
    cfg = ConfigOptions()
    cfg.delimiter = PERSIST_DELIMITER
    cfg.invoke_prepare_options = False
    log_readahead_size = _qword(db_options.log_readahead_size,
                                "log_readahead_size")
    if log_readahead_size > 0:
        cfg.file_readahead_size = log_readahead_size
    return cfg


def persist_inner(cfg, db_options, cf_names=("default",)):
    """PersistRocksDBOptions (inner) 0x60d2820, options_parser.cc L100-270:
    writes the OPTIONS file, then verifies it by re-reading with the
    ConfigOptions file_readahead_size (VerifyRocksDBOptionsFromFile
    0x60d13a0 -> Parse 0x60cfb60 -> LineFileReader with
    config_options.file_readahead_size). Returns (file_lines, cfg) so the
    caller can run the verify step."""
    _exact_obj(cfg, "cfg")
    _exact_obj(db_options, "db_options")
    if type(cf_names) not in (list, tuple):
        raise ValueError("cf_names must be an exact list or tuple")
    lines = ["# This is a RocksDB option file.",
             "[Version]",
             "  rocksdb_version=8.1.1",
             "  options_file_version=1.0",
             "",
             "[DBOptions]",
             "  log_readahead_size=%d" % _qword(
               db_options.log_readahead_size, "log_readahead_size")]
    for name in cf_names:
        lines += ["", '[CFOptions "%s"]' % name]
    return lines, cfg


def verify_from_file(cfg, db_options, lines):
    """RocksDBOptionsParser::VerifyRocksDBOptionsFromFile 0x60d13a0: forwards
    ConfigOptions+0x30 into Parse 0x60cfb60 (mov 0x30(%rbx),%rax at
    0x60d144d), which builds the LineFileReader with that readahead size
    (options_parser.cc L502-504) and parses the file back. Returns the
    DBOptions the file parses to; raises ValueError on a corrupt file."""
    _exact_obj(cfg, "cfg")
    _exact_obj(db_options, "db_options")
    if type(lines) not in (list, tuple):
        raise ValueError("lines must be an exact list or tuple")
    parsed = parse_options_file(cfg, lines)
    if _qword(parsed.log_readahead_size, "log_readahead_size") != _qword(
            db_options.log_readahead_size, "log_readahead_size"):
        raise ValueError("persisted log_readahead_size %r != %r"
                         % (parsed.log_readahead_size,
                            db_options.log_readahead_size))
    return parsed


def parse_options_file(cfg, lines, file_readahead_size=None):
    """RocksDBOptionsParser::Parse 0x60cfb60 (and the 4-arg overload that
    stores its file_readahead_size argument into ConfigOptions+0x30,
    mov %rdx,0x30(%rbx) at 0x60d0a0f). The readahead size only sizes the
    LineFileReader; it does not change what is parsed."""
    _exact_obj(cfg, "cfg")
    if type(lines) not in (list, tuple):
        raise ValueError("lines must be an exact list or tuple")
    if file_readahead_size is not None:
        _exact_int(file_readahead_size, "file_readahead_size", 1 << 512, -(1 << 512))
    if file_readahead_size is not None:
        file_readahead_size = _qword(file_readahead_size,
                                     "file_readahead_size")
        if file_readahead_size > 0:
            cfg.file_readahead_size = file_readahead_size
    out = DBOptions()
    section = None
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].split()[0]
            continue
        if "=" not in line:
            raise ValueError("not a statement: %r" % raw)
        name, value = (part.strip() for part in line.split("=", 1))
        if section == "DBOptions" and name == "log_readahead_size":
            out.log_readahead_size = _qword(int(value),
                                            "log_readahead_size")
    return out


def persist_round_trip(db_options):
    """End to end: outer Persist -> inner Persist (write) -> Verify
    (re-read with the bridged readahead size). Returns the re-parsed
    DBOptions."""
    _exact_obj(db_options, "db_options")
    _exact_tables()
    cfg = persist_outer(db_options)
    lines, cfg = persist_inner(cfg, db_options)
    return verify_from_file(cfg, db_options, lines)
