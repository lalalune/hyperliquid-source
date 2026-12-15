"""Model of the node #115 DBOptions OptionTypeInfo map and the three
unknowns #4146 left open (the avoid offset mismatch, the max_open_files
offset mismatch, DBOptions+0x21b).

Pinned against work/hl-node-115.bin (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
The map is built by the static initializer
__static_initialization_and_destruction_0v (0x60aa2b0..0x60b1d78):
92 (key, OptionTypeInfo) entries, each a 0xd8-byte pair (0x20-byte key
string + 0xb8-byte OptionTypeInfo record) built by the pair
constructor 0x5d400f0. Offsets and flags are the immediate values the
initializer stores (movq/movl $IMM); the +0xa8 type/verification values
are NOT modelled -- they are loaded into registers the initializer does
not set in the same block, so register tracking is unreliable for them.

Groups: A = MutableDBOptions (flags 0x100, 19 entries), B = the
EnvOptions bool cluster, ImmutableDBOptions-relative (8 entries), C =
DBOptions proper (65 entries). Group B offsets are ImmutableDBOptions
offsets; the ctor packs DBOptions+0x128..0x12d and +0x148 into
+0x108..0x10e. Group C offsets are ImmutableDBOptions offsets; the
ctor packs several from different DBOptions source offsets (see
CTOR_PACK).

Corrections to #4146 (its DBOptions tail was shifted by one byte):
wal_compression is DBOptions+0x217 (not +0x218), atomic_flush +0x218,
avoid_unnecessary_blocking_io +0x219, write_dbid_to_manifest +0x21a.
DBOptions+0x21b..+0x21f is alignment padding before the 8-byte-aligned
log_readahead_size at +0x220.
"""

ARTIFACT_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
STATIC_INITIALIZER = 0x60AA2B0
STATIC_INITIALIZER_END = 0x60B1D78
IMMUTABLEDBOPTIONS_CTOR = 0x60A3B60
DBOPTIONS_CTOR = 0x60B2DB0
BUILDDBOPTIONS = 0x60C2E20
PAIR_CTOR = 0x5D400F0
RECORD_DTOR = 0x5D3F950
STRING_CTOR = 0x609FB90
OPTIONTYPEINFO_SIZE = 0xB8
PAIR_SIZE = 0xD8

# name -> (offset, flags, group). Offset and flags are the immediate
# values stored by the static initializer.
MAP = {
    "allow_os_buffer": (0x0, 0x100, "A"),
    "base_background_compactions": (0x0, 0x100, "A"),
    "max_background_jobs": (0x0, 0x100, "A"),
    "max_background_compactions": (0x4, 0x100, "A"),
    "max_subcompactions": (0x8, 0x100, "A"),
    "avoid_flush_during_shutdown": (0xc, 0x100, "A"),
    "writable_file_max_buffer_size": (0x10, 0x100, "A"),
    "delayed_write_rate": (0x18, 0x100, "A"),
    "max_total_wal_size": (0x20, 0x100, "A"),
    "delete_obsolete_files_period_micros": (0x28, 0x100, "A"),
    "stats_dump_period_sec": (0x30, 0x100, "A"),
    "stats_persist_period_sec": (0x34, 0x100, "A"),
    "stats_history_buffer_size": (0x38, 0x100, "A"),
    "max_open_files": (0x40, 0x100, "A"),
    "bytes_per_sync": (0x48, 0x100, "A"),
    "wal_bytes_per_sync": (0x50, 0x100, "A"),
    "strict_bytes_per_sync": (0x58, 0x100, "A"),
    "compaction_readahead_size": (0x60, 0x100, "A"),
    "max_background_flushes": (0x68, 0x100, "A"),
    "advise_random_on_open": (0x10e, 0x0, "B"),
    "allow_mmap_reads": (0x108, 0x0, "B"),
    "allow_fallocate": (0x10c, 0x0, "B"),
    "allow_mmap_writes": (0x109, 0x0, "B"),
    "use_direct_reads": (0x10a, 0x0, "B"),
    "use_direct_writes": (0x0, 0x0, "B"),
    "use_direct_io_for_flush_and_compaction": (0x10b, 0x0, "B"),
    "allow_2pc": (0x173, 0x0, "B"),
    "create_if_missing": (0x0, 0x0, "C"),
    "create_missing_column_families": (0x1, 0x0, "C"),
    "disableDataSync": (0x0, 0x0, "C"),
    "disable_data_sync": (0x0, 0x0, "C"),
    "enable_thread_tracking": (0x158, 0x0, "C"),
    "error_if_exists": (0x2, 0x0, "C"),
    "experimental_allow_mempurge": (0x0, 0x0, "C"),
    "experimental_mempurge_policy": (0x0, 0x0, "C"),
    "experimental_mempurge_threshold": (0x0, 0x0, "C"),
    "is_fd_close_on_exec": (0x10d, 0x0, "C"),
    "paranoid_checks": (0x3, 0x0, "C"),
    "flush_verify_memtable_count": (0x4, 0x0, "C"),
    "track_and_verify_wals_in_manifest": (0x5, 0x0, "C"),
    "verify_sst_unique_id_in_manifest": (0x6, 0x0, "C"),
    "skip_log_error_on_recovery": (0x0, 0x0, "C"),
    "skip_stats_update_on_db_open": (0x170, 0x0, "C"),
    "skip_checking_sst_file_sizes_on_db_open": (0x171, 0x0, "C"),
    "new_table_reader_for_compaction_inputs": (0x0, 0x0, "C"),
    "random_access_max_buffer_size": (0x130, 0x0, "C"),
    "use_adaptive_mutex": (0x138, 0x0, "C"),
    "use_fsync": (0x58, 0x0, "C"),
    "max_file_opening_threads": (0x44, 0x0, "C"),
    "table_cache_numshardbits": (0xe0, 0x0, "C"),
    "db_write_buffer_size": (0x110, 0x0, "C"),
    "keep_log_file_num": (0xc8, 0x0, "C"),
    "recycle_log_file_num": (0xd0, 0x0, "C"),
    "log_file_time_to_roll": (0xc0, 0x0, "C"),
    "manifest_preallocation_size": (0x100, 0x0, "C"),
    "max_log_file_size": (0xb8, 0x0, "C"),
    "db_log_dir": (0x78, 0x0, "C"),
    "wal_dir": (0x98, 0x0, "C"),
    "WAL_size_limit_MB": (0xf0, 0x0, "C"),
    "WAL_ttl_seconds": (0xe8, 0x0, "C"),
    "max_manifest_file_size": (0xd8, 0x0, "C"),
    "persist_stats_to_disk": (0x199, 0x0, "C"),
    "fail_if_options_file_error": (0x190, 0x0, "C"),
    "enable_pipelined_write": (0x159, 0x0, "C"),
    "unordered_write": (0x15a, 0x0, "C"),
    "allow_concurrent_memtable_write": (0x15b, 0x0, "C"),
    "enable_write_thread_adaptive_yield": (0x15c, 0x0, "C"),
    "write_thread_slow_yield_usec": (0x168, 0x0, "C"),
    "max_write_batch_group_size_bytes": (0xf8, 0x0, "C"),
    "write_thread_max_yield_usec": (0x160, 0x0, "C"),
    "dump_malloc_stats": (0x191, 0x0, "C"),
    "avoid_flush_during_recovery": (0x192, 0x0, "C"),
    "allow_ingest_behind": (0x193, 0x0, "C"),
    "preserve_deletes": (0x0, 0x0, "C"),
    "concurrent_prepare": (0x0, 0x0, "C"),
    "two_write_queues": (0x194, 0x0, "C"),
    "manual_wal_flush": (0x195, 0x0, "C"),
    "wal_compression": (0x196, 0x0, "C"),
    "seq_per_batch": (0x0, 0x0, "C"),
    "atomic_flush": (0x197, 0x0, "C"),
    "avoid_unnecessary_blocking_io": (0x198, 0x0, "C"),
    "write_dbid_to_manifest": (0x19a, 0x0, "C"),
    "log_readahead_size": (0x1a0, 0x0, "C"),
    "best_efforts_recovery": (0x1b8, 0x0, "C"),
    "max_bgerror_resume_count": (0x1bc, 0x0, "C"),
    "bgerror_resume_retry_interval": (0x1c0, 0x0, "C"),
    "db_host_id": (0x1d0, 0x1, "C"),
    "rate_limiter": (0x10, 0x2001, "C"),
    "rate_limiter_bytes_per_sec": (0x10, 0x2001, "C"),
    "allow_data_in_errors": (0x1c8, 0x0, "C"),
    "listeners": (0x140, 0x1, "C"),
    "enforce_single_del_contracts": (0x238, 0x0, "C"),
}

# ImmutableDBOptions ctor pack: destination slot (ImmutableDBOptions
# offset) -> DBOptions source bytes, in BYTE order (low byte first).
# Only the slots the ctor packs from a different source offset are
# listed; the rest of the struct is copied by the -0x28 shifted
# movdqu block (DBOptions+0x100..0x188 -> ImmutableDBOptions+0xd8..0x138).
CTOR_PACK = {
    0x158: (0x1C0, 0x1D0, 0x1D1, 0x1D2),
    0x15C: (0x1D3,),
    0x190: (0x210, 0x211, 0x212, 0x214),
    0x194: (0x215, 0x216),
    0x196: (0x217,),
    0x197: (0x218, 0x219, 0x138, 0x21A),
    0x108: (0x128, 0x129, 0x12A, 0x12B),
    0x10C: (0x12C, 0x12D),
    0x10E: (0x148,),
}

# BuildDBOptions (0x60c2e20): group-A option name -> MutableDBOptions
# offset the function reads (r12), stored into DBOptions (rbx).
BUILDDBOPTIONS_READS = {
    "max_background_compactions": 0x4,
    "max_subcompactions": 0x8,
    "max_total_wal_size": 0x20,
    "delete_obsolete_files_period_micros": 0x28,
    "max_open_files": 0x40,
    "bytes_per_sync": 0x48,
    "wal_bytes_per_sync": 0x50,
    "strict_bytes_per_sync": 0x58,
    "max_background_flushes": 0x68,
}

# The DBOptions tail, corrected: DBOptions offset -> field name. This
# is the source side of the ctor pack; the map side is MAP above.
# +0x21b..+0x21f is NOT a field (see is_padding).
DBOPTIONS_TAIL = {
    0x217: "wal_compression",
    0x218: "atomic_flush",
    0x219: "avoid_unnecessary_blocking_io",
    0x21A: "write_dbid_to_manifest",
}

# The +0x21b census: the five struct-field uses are all %rbx in one
# function (FDE 0x5a897e0..0x5a8a1cc) that operates on a different
# struct, not DBOptions; the other twenty are %rsp stack slots.
CENSUS_21B_STRUCT_FIELD_SITES = (
    0x5A89943, 0x5A899A2, 0x5A89FCC, 0x5A8A19D, 0x5A8A1B3,
)
CENSUS_21B_STRUCT_FIELD_FDE = (0x5A897E0, 0x5A8A1CC)
CENSUS_21B_RSP_SLOTS = 20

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
    _exact_int(BUILDDBOPTIONS, "builddboptions", 1 << 64, -(1 << 63))
    _exact_dict(BUILDDBOPTIONS_READS, "builddboptions reads")
    _exact_pinned(BUILDDBOPTIONS_READS, "builddboptions reads")
    _exact_int(CENSUS_21B_RSP_SLOTS, "census 21b rsp slots", 1 << 64, -(1 << 63))
    _exact_tuple(CENSUS_21B_STRUCT_FIELD_FDE, "census 21b struct field fde")
    _exact_pinned(CENSUS_21B_STRUCT_FIELD_FDE, "census 21b struct field fde")
    _exact_tuple(CENSUS_21B_STRUCT_FIELD_SITES, "census 21b struct field sites")
    _exact_pinned(CENSUS_21B_STRUCT_FIELD_SITES, "census 21b struct field sites")
    _exact_dict(CTOR_PACK, "ctor pack")
    _exact_pinned(CTOR_PACK, "ctor pack")
    _exact_int(DBOPTIONS_CTOR, "dboptions ctor", 1 << 64, -(1 << 63))
    _exact_dict(DBOPTIONS_TAIL, "dboptions tail")
    _exact_pinned(DBOPTIONS_TAIL, "dboptions tail")
    _exact_int(IMMUTABLEDBOPTIONS_CTOR, "immutabledboptions ctor", 1 << 64, -(1 << 63))
    _exact_dict(MAP, "map")
    _exact_pinned(MAP, "map")
    _exact_int(OPTIONTYPEINFO_SIZE, "optiontypeinfo size", 1 << 64, -(1 << 63))
    _exact_int(PAIR_CTOR, "pair ctor", 1 << 64, -(1 << 63))
    _exact_int(PAIR_SIZE, "pair size", 1 << 64, -(1 << 63))
    _exact_int(RECORD_DTOR, "record dtor", 1 << 64, -(1 << 63))
    _exact_int(STATIC_INITIALIZER, "static initializer", 1 << 64, -(1 << 63))
    _exact_int(STATIC_INITIALIZER_END, "static initializer end", 1 << 64, -(1 << 63))
    _exact_int(STRING_CTOR, "string ctor", 1 << 64, -(1 << 63))

def _exact(value, name, mask=(1 << 64) - 1):
    _exact_int(value, "value", 1 << 128, -(1 << 128))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 128, -(1 << 128))
    _exact_tables()
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _name(value):
    _exact_str(value, "name")
    _exact_tables()
    if type(value) is not str:
        raise ValueError("name must be exact text")
    return value


def _offset(value, name="offset"):
    _exact_int(value, "value", 1 << 128, -(1 << 128))
    _exact_str(name, "name")
    _exact_tables()
    # Struct offsets are read exactly; negative/wide spellings
    # never alias a real offset.
    if type(value) is not int or value < 0 or value >= (1 << 64):
        raise ValueError("%s must be an exact offset" % name)
    return value



def lookup(name):
    """(offset, flags, group) for a map entry name, or None."""
    _exact_str(name, "name")
    _exact_tables()
    return MAP.get(_name(name))


def offset_of(name):
    """The map offset for a name, or None."""
    _exact_str(name, "name")
    _exact_tables()
    entry = MAP.get(_name(name))
    return entry[0] if entry else None


def names_at(offset, group=None):
    """Names whose map offset is `offset` (optionally in one group)."""
    _exact_int(offset, "offset", 1 << 128, -(1 << 128))
    if group is not None:
        _exact_str(group, "group")
    _exact_tables()
    offset = _offset(offset)
    if group is not None:
        _name(group)
    return sorted(
        name
        for name, (off, _flags, grp) in MAP.items()
        if off == offset and (group is None or grp == group)
    )


def group_entries(group):
    """Names in one group, in initializer (block) order."""
    _exact_str(group, "group")
    _exact_tables()
    _name(group)
    return [name for name, (_off, _flags, grp) in MAP.items()
            if grp == group]


def ctor_pack_source(dst_offset):
    """DBOptions source bytes the ImmutableDBOptions ctor packs into
    the destination slot `dst_offset`, or None if the ctor does not
    pack that slot from a different offset."""
    _exact_int(dst_offset, "dst_offset", 1 << 128, -(1 << 128))
    _exact_tables()
    return CTOR_PACK.get(_offset(dst_offset, "destination offset"))


def mutable_offset(name):
    """The MutableDBOptions offset BuildDBOptions reads for a group-A
    option name, or None."""
    _exact_str(name, "name")
    _exact_tables()
    return BUILDDBOPTIONS_READS.get(_name(name))


def dboptions_tail_field(dboptions_offset):
    """Field name at a DBOptions tail offset, or None."""
    _exact_int(dboptions_offset, "dboptions_offset", 1 << 128, -(1 << 128))
    _exact_tables()
    return DBOPTIONS_TAIL.get(_offset(dboptions_offset))


def is_padding(dboptions_offset):
    """True for DBOptions+0x21b..+0x21f: alignment padding before the
    8-byte-aligned log_readahead_size at +0x220. No DBOptions or
    ImmutableDBOptions function reads or writes these bytes; the only
    +0x21b struct-field accesses binary-wide belong to a different
    struct (see CENSUS_21B_STRUCT_FIELD_SITES)."""
    _exact_int(dboptions_offset, "dboptions_offset", 1 << 128, -(1 << 128))
    _exact_tables()
    return 0x21B <= _offset(dboptions_offset) <= 0x21F


def map_offset_for_dboptions_tail(dboptions_offset):
    """The map (ImmutableDBOptions) offset for a DBOptions tail byte,
    via the ctor pack, or None if the byte is padding."""
    _exact_int(dboptions_offset, "dboptions_offset", 1 << 128, -(1 << 128))
    _exact_tables()
    dboptions_offset = _offset(dboptions_offset)
    if is_padding(dboptions_offset):
        return None
    for dst, srcs in CTOR_PACK.items():
        if dboptions_offset in srcs:
            return dst + srcs.index(dboptions_offset)
    return None
