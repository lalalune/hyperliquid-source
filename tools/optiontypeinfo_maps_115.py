"""Model of the node #115 OptionTypeInfo maps and their consumers.

The static initializer 0x60aa2b0 builds TWO OptionTypeInfo maps (not one,
as RE-001-optiontypeinfo-mismatches-115 claimed) plus four enum-name maps:

  mutable map    0x6506dc0  19 entries  (MutableDBOptions fields)
  dboptions map  0x6506d80  81 entries  (DBOptions fields: 73 pair-ctor
                               pairs + 8 special pairs)
  enum maps      0x6506ec0  WalRecoveryMode (4 names)
                 0x6506e80  AccessHint (4 names)
                 0x6506e40  CacheTier (2 names)
                 0x6506e00  InfoLogLevel (6 names)

Each entry is (name, offset, type, verification, flags, enum_map).
Offsets are byte offsets into the struct the map serves; type and
verification are the two 32-bit halves of the record's +0xa8 qword.
The tables below are generated from
research/work-items/RE-001-optiontypeinfo-maps-115/records.json and
cross-checked against it by that packet's verify.py.

Consumers (all in the same binary, bound to the same artifact digest):
  apply   0x60bedc0  per-entry apply: verification 4 returns Status OK
                     immediately (the entry is accepted and ignored; its
                     offset is never dereferenced); otherwise the field is
                     options_base + offset and the value is parsed by the
                     record's first std::function, or by the built-in type
                     jump table at 0x9786b4 when that function is empty.
  lookup  0x60ba0b0  map lookup; unknown keys split on '.' for nested
                     lookup (e.g. TableOptions.BlockBasedTable.*).
  dump    0x60a47f0  serializes every entry of both maps (OPTIONS-file
                     writer path) via 0x6099ce0 and the serialize dispatch
                     0x60ba600 (jump table 0x978650).

The model implements apply/serialize for the built-in scalar and enum
types.  Nested-struct (types 21/22) and shared-ptr (type 26) entries
carry a custom parse std::function; the model reports them as such
instead of guessing a scalar write.  Type 13 (wal_compression) parses
through the runtime-built .bss name registry 0x6507120, whose names are
not recoverable from the static file, so the model accepts its integer
value only.
"""

if __package__:
    from . import find_family_merge_115 as parsers, serializer_115
else:
    import find_family_merge_115 as parsers
    import serializer_115


MUTABLE_MAP_ADDRESS = 0x6506DC0
DBOPTIONS_MAP_ADDRESS = 0x6506D80
ARTIFACT_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)

# (name, offset, type, verification, flags, enum_map)
MUTABLE_ENTRIES = [
    ("allow_os_buffer", 0x0, 0, 4, 0x100, None),
    ("base_background_compactions", 0x0, 1, 4, 0x100, None),
    ("max_background_jobs", 0x0, 1, 0, 0x100, None),
    ("max_background_compactions", 0x4, 1, 0, 0x100, None),
    ("max_subcompactions", 0x8, 6, 0, 0x100, None),
    ("avoid_flush_during_shutdown", 0xc, 0, 0, 0x100, None),
    ("writable_file_max_buffer_size", 0x10, 8, 0, 0x100, None),
    ("delayed_write_rate", 0x18, 7, 0, 0x100, None),
    ("max_total_wal_size", 0x20, 7, 0, 0x100, None),
    ("delete_obsolete_files_period_micros", 0x28, 7, 0, 0x100, None),
    ("stats_dump_period_sec", 0x30, 4, 0, 0x100, None),
    ("stats_persist_period_sec", 0x34, 4, 0, 0x100, None),
    ("stats_history_buffer_size", 0x38, 8, 0, 0x100, None),
    ("max_open_files", 0x40, 1, 0, 0x100, None),
    ("bytes_per_sync", 0x48, 7, 0, 0x100, None),
    ("wal_bytes_per_sync", 0x50, 7, 0, 0x100, None),
    ("strict_bytes_per_sync", 0x58, 0, 0, 0x100, None),
    ("compaction_readahead_size", 0x60, 8, 0, 0x100, None),
    ("max_background_flushes", 0x68, 1, 0, 0x100, None),
]

# (name, offset, type, verification, flags, enum_map)
DBOPTIONS_ENTRIES = [
    ("advise_random_on_open", 0x10e, 0, 0, 0x0, None),
    ("allow_mmap_reads", 0x108, 0, 0, 0x0, None),
    ("allow_fallocate", 0x10c, 0, 0, 0x0, None),
    ("allow_mmap_writes", 0x109, 0, 0, 0x0, None),
    ("use_direct_reads", 0x10a, 0, 0, 0x0, None),
    ("use_direct_writes", 0x0, 0, 4, 0x0, None),
    ("use_direct_io_for_flush_and_compaction", 0x10b, 0, 0, 0x0, None),
    ("allow_2pc", 0x173, 0, 0, 0x0, None),
    ("create_if_missing", 0x0, 0, 0, 0x0, None),
    ("create_missing_column_families", 0x1, 0, 0, 0x0, None),
    ("disableDataSync", 0x0, 0, 4, 0x0, None),
    ("disable_data_sync", 0x0, 0, 4, 0x0, None),
    ("enable_thread_tracking", 0x158, 0, 0, 0x0, None),
    ("error_if_exists", 0x2, 0, 0, 0x0, None),
    ("experimental_allow_mempurge", 0x0, 0, 4, 0x0, None),
    ("experimental_mempurge_policy", 0x0, 9, 4, 0x0, None),
    ("experimental_mempurge_threshold", 0x0, 10, 4, 0x0, None),
    ("is_fd_close_on_exec", 0x10d, 0, 0, 0x0, None),
    ("paranoid_checks", 0x3, 0, 0, 0x0, None),
    ("flush_verify_memtable_count", 0x4, 0, 0, 0x0, None),
    ("track_and_verify_wals_in_manifest", 0x5, 0, 0, 0x0, None),
    ("verify_sst_unique_id_in_manifest", 0x6, 0, 0, 0x0, None),
    ("skip_log_error_on_recovery", 0x0, 0, 4, 0x0, None),
    ("skip_stats_update_on_db_open", 0x170, 0, 0, 0x0, None),
    ("skip_checking_sst_file_sizes_on_db_open", 0x171, 0, 0, 0x0, None),
    ("new_table_reader_for_compaction_inputs", 0x0, 0, 4, 0x0, None),
    ("random_access_max_buffer_size", 0x130, 8, 0, 0x0, None),
    ("use_adaptive_mutex", 0x138, 0, 0, 0x0, None),
    ("use_fsync", 0x58, 0, 0, 0x0, None),
    ("max_file_opening_threads", 0x44, 1, 0, 0x0, None),
    ("table_cache_numshardbits", 0xe0, 1, 0, 0x0, None),
    ("db_write_buffer_size", 0x110, 8, 0, 0x0, None),
    ("keep_log_file_num", 0xc8, 8, 0, 0x0, None),
    ("recycle_log_file_num", 0xd0, 8, 0, 0x0, None),
    ("log_file_time_to_roll", 0xc0, 8, 0, 0x0, None),
    ("manifest_preallocation_size", 0x100, 8, 0, 0x0, None),
    ("max_log_file_size", 0xb8, 8, 0, 0x0, None),
    ("db_log_dir", 0x78, 9, 0, 0x0, None),
    ("wal_dir", 0x98, 9, 0, 0x0, None),
    ("WAL_size_limit_MB", 0xf0, 7, 0, 0x0, None),
    ("WAL_ttl_seconds", 0xe8, 7, 0, 0x0, None),
    ("max_manifest_file_size", 0xd8, 7, 0, 0x0, None),
    ("persist_stats_to_disk", 0x199, 0, 0, 0x0, None),
    ("fail_if_options_file_error", 0x190, 0, 0, 0x0, None),
    ("enable_pipelined_write", 0x159, 0, 0, 0x0, None),
    ("unordered_write", 0x15a, 0, 0, 0x0, None),
    ("allow_concurrent_memtable_write", 0x15b, 0, 0, 0x0, None),
    ("enable_write_thread_adaptive_yield", 0x15c, 0, 0, 0x0, None),
    ("write_thread_slow_yield_usec", 0x168, 7, 0, 0x0, None),
    ("max_write_batch_group_size_bytes", 0xf8, 7, 0, 0x0, None),
    ("write_thread_max_yield_usec", 0x160, 7, 0, 0x0, None),
    ("dump_malloc_stats", 0x191, 0, 0, 0x0, None),
    ("avoid_flush_during_recovery", 0x192, 0, 0, 0x0, None),
    ("allow_ingest_behind", 0x193, 0, 0, 0x0, None),
    ("preserve_deletes", 0x0, 0, 4, 0x0, None),
    ("concurrent_prepare", 0x0, 0, 4, 0x0, None),
    ("two_write_queues", 0x194, 0, 0, 0x0, None),
    ("manual_wal_flush", 0x195, 0, 0, 0x0, None),
    ("wal_compression", 0x196, 13, 0, 0x0, None),
    ("seq_per_batch", 0x0, 0, 4, 0x0, None),
    ("atomic_flush", 0x197, 0, 0, 0x0, None),
    ("avoid_unnecessary_blocking_io", 0x198, 0, 0, 0x0, None),
    ("write_dbid_to_manifest", 0x19a, 0, 0, 0x0, None),
    ("log_readahead_size", 0x1a0, 8, 0, 0x0, None),
    ("best_efforts_recovery", 0x1b8, 0, 0, 0x0, None),
    ("max_bgerror_resume_count", 0x1bc, 1, 0, 0x0, None),
    ("bgerror_resume_retry_interval", 0x1c0, 7, 0, 0x0, None),
    ("db_host_id", 0x1d0, 9, 0, 0x1, None),
    ("rate_limiter", 0x10, 26, 4, 0x2001, None),
    ("rate_limiter_bytes_per_sec", 0x10, 26, 0, 0x2001, None),
    ("allow_data_in_errors", 0x1c8, 0, 0, 0x0, None),
    ("listeners", 0x140, 20, 2, 0x1, None),
    ("enforce_single_del_contracts", 0x238, 0, 0, 0x0, None),
    ("env", 0x8, 26, 0, 0x2001, None),
    ("info_log_level", 0x40, 18, 0, 0x0, "0x6506e00"),
    ("statistics", 0x48, 22, 0, 0x3401, None),
    ("access_hint_on_compaction_start", 0x128, 18, 0, 0x0, "0x6506e80"),
    ("wal_recovery_mode", 0x172, 18, 0, 0x0, "0x6506ec0"),
    ("wal_filter", 0x188, 22, 1, 0x1201, None),
    ("file_checksum_gen_factory", 0x1a8, 22, 3, 0x1400, None),
    ("lowest_used_cache_tier", 0x1f8, 18, 0, 0x0, "0x6506e40"),
]

ENUM_MAPS = {
    "0x6506ec0": {"kTolerateCorruptedTailRecords": 0,
                  "kAbsoluteConsistency": 1,
                  "kPointInTimeRecovery": 2,
                  "kSkipAnyCorruptedRecords": 3},
    "0x6506e80": {"NONE": 0, "NORMAL": 1, "SEQUENTIAL": 2, "WILLNEED": 3},
    "0x6506e40": {"kVolatileTier": 0, "kNonVolatileBlockTier": 1},
    "0x6506e00": {"DEBUG_LEVEL": 0, "INFO_LEVEL": 1, "WARN_LEVEL": 2,
                  "ERROR_LEVEL": 3, "FATAL_LEVEL": 4, "HEADER_LEVEL": 5},
}

# Integer and bool branches of 0x60bedc0, indexed by the signed
# relative offsets at 0x9786b4. Kinds 1 and 2 differ before the store.
INTEGER_PARSERS = {
    0: parsers.bool_parse,
    1: parsers.stoi_parse,
    2: parsers.i32_via_stoll_parse,
    3: parsers.stoll_parse,
    4: parsers.u32_parse,
    5: parsers.u8_parse,
    6: parsers.u32_parse,
    7: parsers.stoull_parse,
    8: parsers.stoull_alias_parse,
}
# Types routed to the nested-struct parse at 0x60bf1e0.
_STRUCT_TYPES = {21, 22}
# Types with a custom parse std::function and no built-in case.
_CUSTOM_TYPES = {20, 26}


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
        if not -(1 << 63) <= value <= (1 << 64):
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



def _exact_tables():
    _exact_str(ARTIFACT_SHA256, "artifact sha256")
    _exact_list(DBOPTIONS_ENTRIES, "dboptions entries")
    _exact_pinned(DBOPTIONS_ENTRIES, "dboptions entries")
    _exact_int(DBOPTIONS_MAP_ADDRESS, "dboptions map address", 1 << 64, -(1 << 63))
    _exact_dict(ENUM_MAPS, "enum maps")
    _exact_pinned(ENUM_MAPS, "enum maps")
    _exact_dict(INTEGER_PARSERS, "integer parsers")
    _exact_list(MUTABLE_ENTRIES, "mutable entries")
    _exact_pinned(MUTABLE_ENTRIES, "mutable entries")
    _exact_int(MUTABLE_MAP_ADDRESS, "mutable map address", 1 << 64, -(1 << 63))
    _exact_set(_CUSTOM_TYPES, " custom types")
    _exact_pinned(_CUSTOM_TYPES, " custom types")
    _exact_set(_STRUCT_TYPES, " struct types")
    _exact_pinned(_STRUCT_TYPES, " struct types")

def parse_integer(kind, value):
    """Parse before assigning the field, including any suffix and range check."""
    _exact_int(kind, "kind", 1 << 128, -(1 << 128))
    _exact_str(value, "value")
    _exact_tables()
    if type(value) is not str:
        raise ValueError("expected option text")
    try:
        parsed = INTEGER_PARSERS[kind](value)
    except parsers.ParseError as exc:
        raise ValueError(f"bad type {kind} value: {value!r}") from exc
    return bool(parsed) if kind == 0 else parsed


def emit_integer(kind, value):
    """0x60ba600 reads the stored byte, dword or qword for this kind."""
    _exact_int(kind, "kind", 1 << 128, -(1 << 128))
    if type(value) not in (bool, int):
        raise ValueError("value must be an exact bool or int")
    _exact_tables()
    if kind == 0 and type(value) is bool:
        value = int(value)
    return serializer_115.serialize(kind, value)[1]


def entries(map_name):
    """All entries of one map, in initializer order."""
    _exact_str(map_name, "map_name")
    _exact_tables()
    if map_name == "mutable":
        return list(MUTABLE_ENTRIES)
    if map_name == "dboptions":
        return list(DBOPTIONS_ENTRIES)
    raise ValueError(f"unknown map {map_name!r}")


def lookup(name):
    """(map_name, entry) for an option name, or None when unknown."""
    _exact_str(name, "name")
    _exact_tables()
    for entry in MUTABLE_ENTRIES:
        if entry[0] == name:
            return ("mutable", entry)
    for entry in DBOPTIONS_ENTRIES:
        if entry[0] == name:
            return ("dboptions", entry)
    return None


def offset_zero_entries():
    """The 15 offset-0 entries: (real first fields, ignored entries)."""
    _exact_tables()
    real, ignored = [], []
    for map_name, table in (("mutable", MUTABLE_ENTRIES),
                            ("dboptions", DBOPTIONS_ENTRIES)):
        for entry in table:
            if entry[1] == 0:
                (real if entry[3] == 0 else ignored).append(
                    (map_name, entry))
    return real, ignored


def _parse_scalar(type_, value):
    _exact_int(type_, "type_", 1 << 128, -(1 << 128))
    _exact_str(value, "value")
    _exact_tables()
    if type_ in INTEGER_PARSERS:
        return parse_integer(type_, value)
    if type_ == 9:  # string
        return value
    if type_ == 10:  # double
        return float(value)
    raise ValueError(f"type {type_} has no built-in scalar parse")


def apply(options, name, value):
    """Apply one name=value pair the way 0x60bedc0 does.

    ``options`` is {"mutable": {offset: value}, "dboptions": {offset: value}}.
    Returns (status, applied, note): status is "OK" or an error string,
    applied says whether a field was written, note explains custom-path
    entries.  Mirrors the binary: unknown names error, verification 4 is
    accepted and ignored, enum names resolve through the enum map, and
    struct/shared-ptr entries need their custom parse function.
    """
    _exact_dict(options, "options")
    for _map in ("mutable", "dboptions"):
        if _map in options:
            _exact_dict(options[_map], "options " + _map)
    _exact_str(name, "name")
    _exact_str(value, "value")
    _exact_tables()
    found = lookup(name)
    if found is None:
        return (f"Unrecognized option: {name}", False, "unknown name")
    map_name, entry = found
    _, offset, type_, verification, _flags, enum_map = entry
    if verification == 4:
        # 0x60bedeb: cmpl $0x4,0xac(%rsi); je 0x60bf000 (Status OK).
        return ("OK", False, "verification 4: accepted and ignored")
    if type_ == 18:  # enum via the mid-helper std::functions
        names = ENUM_MAPS[enum_map]
        if value in names:
            options[map_name][offset] = names[value]
            return ("OK", True, f"enum {value}={names[value]}")
        try:
            v = int(value, 0)
        except ValueError:
            return (f"Error parsing: {name}={value}", False,
                    "unknown enum name")
        if v not in names.values():
            return (f"Error parsing: {name}={value}", False,
                    "enum value out of range")
        options[map_name][offset] = v
        return ("OK", True, f"enum value {v}")
    if type_ == 13:  # wal_compression: .bss registry, names not static
        try:
            v = int(value, 0)
        except ValueError:
            return (f"Error parsing: {name}={value}", False,
                    "type-13 names live in the runtime-built registry")
        options[map_name][offset] = v
        return ("OK", True, "type-13 integer value")
    if type_ in _STRUCT_TYPES or type_ in _CUSTOM_TYPES:
        return ("OK", False,
                f"type {type_}: custom parse std::function; "
                "not a built-in scalar write")
    try:
        parsed = _parse_scalar(type_, value)
    except ValueError as exc:
        return (f"Error parsing: {name}={value} ({exc})", False,
                "parse failed")
    options[map_name][offset] = parsed
    return ("OK", True, "scalar write")


def serialize(options, name):
    """Render one option's value the way the 0x60ba600 dispatch does."""
    _exact_dict(options, "options")
    for _map in ("mutable", "dboptions"):
        if _map in options:
            _exact_dict(options[_map], "options " + _map)
    _exact_str(name, "name")
    _exact_tables()
    found = lookup(name)
    if found is None:
        raise KeyError(name)
    map_name, entry = found
    _, offset, type_, verification, _flags, enum_map = entry
    if verification == 4:
        return None  # ignored entries have no serialized value
    value = options[map_name].get(offset)
    if value is None:
        return None
    if type_ in INTEGER_PARSERS:
        return emit_integer(type_, value)
    if type_ == 9:
        return value
    if type_ == 10:
        return repr(value)
    if type_ == 18:
        names = {v: k for k, v in ENUM_MAPS[enum_map].items()}
        return names.get(value, str(value))
    return str(value)
