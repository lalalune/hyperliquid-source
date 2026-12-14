"""Model of node #115's Logger and AutoRollLogger vtable maps (RE-001).

Pure-Python model of the behaviors pinned by the evidence packet
research/work-items/RE-001-logger-vtable-full-map-115/ for
lalalune/hyperliquid-source node #115 (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The model covers the complete Logger + AutoRollLogger vtable maps
(11 slots each), the level gates, the log-write path (timestamp
format, dirty flag, cached-size refresh), the rollover triggers, the
header queue, the writer error contract, and the object layouts --
each rule traced to a function body in the packet's verbatim excerpts.
Gate results describe initial admission, with EnvLogger HEADER re-gating
modeled separately. AutoRollLogger downstream emission remains unresolved.
"""

ARTIFACT_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)

# InfoLogLevel (env.h): 0=DEBUG, 1=INFO, 2=WARN, 3=ERROR, 4=FATAL,
# 5=HEADER.
DEBUG_LEVEL = 0
INFO_LEVEL = 1
WARN_LEVEL = 2
ERROR_LEVEL = 3
FATAL_LEVEL = 4
HEADER_LEVEL = 5

# PerfLevel: 0=kDisable, 1=kEnableCount, 2=kEnableTimeExceptForMutex,
# 3=kEnableTime, 4=kEnableTimeAndCPUTime.  Timing is active iff > 2.
PERF_DISABLE = 0
PERF_ENABLE_COUNT = 1
PERF_ENABLE_TIME_EXCEPT_MUTEX = 2
PERF_ENABLE_TIME = 3
PERF_ENABLE_TIME_AND_CPU = 4

# EnvLogger Logv (0x5fce280): refresh the cached file size at +0x130
# iff (size - last) exceeds this threshold.
SIZE_REFRESH_THRESHOLD = 0x4C4B3F  # 4,999,999

# The timestamp format string at 0x968038 (verbatim C format).
TIMESTAMP_FORMAT = "%04d/%02d/%02d-%02d:%02d:%02d.%06d %llu "
# The same format expressed for Python's % operator (%llu -> %d).
_PY_TIMESTAMP_FORMAT = "%04d/%02d/%02d-%02d:%02d:%02d.%06d %d "

# Writer error message, assembled from the two 16-byte chunks at
# 0x451480 ("Writer has previ") and 0x452bf0 (" previous error.").
WRITER_PREVIOUS_ERROR = "Writer has previous error."

# CloseImpl worker error prefix (0x966d00, 36 chars).
CLOSE_ERROR_PREFIX = "Close of log file failed with error:"

# IOStatus code for the writer/close errors.
K_IO_ERROR = 5

# The AutoRollLogger roll function (0x6058110) and its callees.
AUTOROLL_ROLL_FN = 0x6058110
AUTOROLL_TIMECHECK_FN = 0x6057310
AUTOROLL_RELOG_FN = 0x60572A0

# Object sizes: EnvLogger 0x140 (inside a 0x150-byte
# _Sp_counted_ptr_inplace<EnvLogger> control block); AutoRollLogger
# 0x290 (operator delete of 0x290 in D0).
ENVLOGGER_SIZE = 0x140
ENVLOGGER_CONTROL_BLOCK_SIZE = 0x150
AUTOROLL_SIZE = 0x290

# EnvLogger vtable 0x64cda68 / AutoRollLogger vtable 0x64d1f00.
ENVLOGGER_VTABLE = 0x64CDA68
AUTOROLL_VTABLE = 0x64D1F00

ENVLOGGER_SLOTS = {
    0: (0x5FCFB90, "~EnvLogger (D1)"),
    1: (0x5FCFDE0, "~EnvLogger (D0)"),
    2: (0x5FCC410, "Close()"),
    3: (0x5FCC200, "LogHeader(const char*, va_list)"),
    4: (0x5FCE280, "Logv(const char*, va_list)"),
    5: (0x5FCD400, "Logv(InfoLogLevel, const char*, va_list)"),
    6: (0x5FCCED0, "GetLogFileSize() const"),
    7: (0x5FCE130, "Flush()"),
    8: (0x5FCC220, "GetInfoLogLevel() const"),
    9: (0x5FCC230, "SetInfoLogLevel(InfoLogLevel)"),
    10: (0x5FCEAE0, "CloseImpl()"),
}

AUTOROLL_SLOTS = {
    0: (0x60576B0, "~AutoRollLogger (D1)"),
    1: (0x6057D00, "~AutoRollLogger (D0)"),
    2: (0x5FCC410, "Close()"),  # shared with EnvLogger
    3: (0x6057000, "LogHeader(const char*, va_list)"),
    4: (0x6058770, "Logv(const char*, va_list)"),
    5: (0x5FCD400, "Logv(InfoLogLevel, const char*, va_list)"),  # shared
    6: (0x6057590, "GetLogFileSize() const"),
    7: (0x6057440, "Flush()"),
    8: (0x60552E0, "GetInfoLogLevel() const"),
    9: (0x6055280, "SetInfoLogLevel(InfoLogLevel)"),
    10: (0x60551D0, "CloseImpl()"),
}

# Shared slots between the two vtables (same function address).
SHARED_SLOTS = (2, 5)

# EnvLogger layout offsets (see the packet README for the field table).
ENVLOGGER_OFF = {
    "vtable": 0x00,
    "closed_": 0x10,
    "log_level_": 0x11,
    "env": 0x18,
    "file": 0x20,
    "writer": 0x28,
    "fname": 0x28,
    "cached_size": 0x98,
    "mutex": 0x108,
    "last_size": 0x130,
    "dirty": 0x138,
}

# AutoRollLogger layout offsets.
AUTOROLL_OFF = {
    "vtable": 0x00,
    "closed_": 0x10,
    "log_level_": 0x11,
    "fname_a": 0x38,
    "fname_b": 0x58,
    "fname_c": 0x78,
    "shared_a": 0x98,
    "shared_b": 0xA8,
    "logger_": 0xB8,
    "log_max_size": 0xD8,
    "time_to_roll": 0xE0,
    "headers": 0xF0,
    "header_count": 0x100,
    "mutex": 0x268,
}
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
    if type(value) not in (Path, type(Path())):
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
            if type(key) not in (str, int, bytes, tuple):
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


def _exact_tables():
    _exact_str(ARTIFACT_SHA256, "artifact sha256")
    _exact_dict(AUTOROLL_OFF, "autoroll off")
    _exact_pinned(AUTOROLL_OFF, "autoroll off")
    _exact_int(AUTOROLL_RELOG_FN, "autoroll relog fn", 1 << 64, -(1 << 63))
    _exact_int(AUTOROLL_ROLL_FN, "autoroll roll fn", 1 << 64, -(1 << 63))
    _exact_int(AUTOROLL_SIZE, "autoroll size", 1 << 64, -(1 << 63))
    _exact_dict(AUTOROLL_SLOTS, "autoroll slots")
    _exact_pinned(AUTOROLL_SLOTS, "autoroll slots")
    _exact_int(AUTOROLL_TIMECHECK_FN, "autoroll timecheck fn", 1 << 64, -(1 << 63))
    _exact_int(AUTOROLL_VTABLE, "autoroll vtable", 1 << 64, -(1 << 63))
    _exact_str(CLOSE_ERROR_PREFIX, "close error prefix")
    _exact_int(DEBUG_LEVEL, "debug level", 1 << 64, -(1 << 63))
    _exact_int(ENVLOGGER_CONTROL_BLOCK_SIZE, "envlogger control block size", 1 << 64, -(1 << 63))
    _exact_dict(ENVLOGGER_OFF, "envlogger off")
    _exact_pinned(ENVLOGGER_OFF, "envlogger off")
    _exact_int(ENVLOGGER_SIZE, "envlogger size", 1 << 64, -(1 << 63))
    _exact_dict(ENVLOGGER_SLOTS, "envlogger slots")
    _exact_pinned(ENVLOGGER_SLOTS, "envlogger slots")
    _exact_int(ENVLOGGER_VTABLE, "envlogger vtable", 1 << 64, -(1 << 63))
    _exact_int(ERROR_LEVEL, "error level", 1 << 64, -(1 << 63))
    _exact_int(FATAL_LEVEL, "fatal level", 1 << 64, -(1 << 63))
    _exact_int(HEADER_LEVEL, "header level", 1 << 64, -(1 << 63))
    _exact_int(INFO_LEVEL, "info level", 1 << 64, -(1 << 63))
    _exact_int(K_IO_ERROR, "k io error", 1 << 64, -(1 << 63))
    _exact_int(MASK64, "mask64", 1 << 64, -(1 << 63))
    _exact_int(PERF_DISABLE, "perf disable", 1 << 64, -(1 << 63))
    _exact_int(PERF_ENABLE_COUNT, "perf enable count", 1 << 64, -(1 << 63))
    _exact_int(PERF_ENABLE_TIME, "perf enable time", 1 << 64, -(1 << 63))
    _exact_int(PERF_ENABLE_TIME_AND_CPU, "perf enable time and cpu", 1 << 64, -(1 << 63))
    _exact_int(PERF_ENABLE_TIME_EXCEPT_MUTEX, "perf enable time except mutex", 1 << 64, -(1 << 63))
    _exact_tuple(SHARED_SLOTS, "shared slots")
    _exact_pinned(SHARED_SLOTS, "shared slots")
    _exact_int(SIZE_REFRESH_THRESHOLD, "size refresh threshold", 1 << 64, -(1 << 63))
    _exact_str(TIMESTAMP_FORMAT, "timestamp format")
    _exact_int(WARN_LEVEL, "warn level", 1 << 64, -(1 << 63))
    _exact_str(WRITER_PREVIOUS_ERROR, "writer previous error")


def _exact(value, name):
    _exact_str(name, "name")
    _exact_tables()
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _qword(value, name):
    _exact_str(name, "name")
    _exact_tables()
    return _exact(value, name) & MASK64


def _byte(value, name):
    _exact_str(name, "name")
    _exact_tables()
    return _exact(value, name) & 0xFF


def level_gate(log_level, level):
    """Initial slot-5 admission at 0x5fcd400, before virtual dispatch.

    The supplied threshold is the object's own +0x11 byte. Subsequent
    EnvLogger HEADER dispatch applies the INFO-level gate again.
    """
    _exact_tables()
    return _exact(level, "level") >= _byte(log_level, "log level")


def envlogger_emission_gate(log_level, level):
    """The two established level gates for EnvLogger, before file I/O."""
    _exact_tables()
    return level_gate(log_level, level) and (
        level != HEADER_LEVEL or level_gate(log_level, INFO_LEVEL))


def perf_timing_active(perf_level):
    """Timing is active iff perf_level > 2 (kEnableTime and above)."""
    _exact_tables()
    return _exact(perf_level, "perf level") > 2


def timestamp_prefix(year, month, day, hour, minute, second, usec,
                     thread_id):
    """The Logv timestamp line (format string at 0x968038)."""
    _exact_int(year, "year", 9999)
    _exact_int(month, "month", 12, 1)
    _exact_int(day, "day", 31, 1)
    _exact_int(hour, "hour", 23)
    _exact_int(minute, "minute", 59)
    _exact_int(second, "second", 60)
    _exact_int(usec, "usec", 999999)
    _exact_int(thread_id, "thread id")
    _exact_tables()
    return _PY_TIMESTAMP_FORMAT % (year, month, day, hour, minute, second,
                                   usec, thread_id)


def ensure_trailing_newline(line):
    """Logv ensures a trailing newline on the formatted line."""
    _exact_str(line, "line")
    _exact_tables()
    return line if line.endswith("\n") else line + "\n"


def size_refresh_needed(size, last_size):
    """EnvLogger Logv refreshes [+0x130] iff (size - [+0x130]) >
    0x4c4b3f.  (size and last_size are u64; the subtraction is the
    unsigned difference as the binary computes it.)"""
    _exact_tables()
    diff = (_exact(size, "size")
            - _exact(last_size, "last size")) & MASK64
    return diff > SIZE_REFRESH_THRESHOLD


def roll_needed(size, log_max_size, time_check):
    """AutoRollLogger Logv (0x6058770): roll iff the time check says so
    (when +0xe0 != 0) or the size gate fires (+0xd8 != 0 and the wrapped
    size >= +0xd8).  `time_check` is the 0x6057310 result (0 = no roll);
    pass False when +0xe0 == 0 (no time roll configured)."""
    _exact_bool(time_check, "time check")
    _exact_tables()
    if time_check:
        return True
    size = _qword(size, "size")
    log_max_size = _qword(log_max_size, "log max size")
    return log_max_size != 0 and size >= log_max_size


def writer_append(has_previous_error):
    """WritableFileWriter Append (0x6054680): if the writer's previous-
    error flag (+0x89) is set, the append fails with kIOError and the
    'Writer has previous error.' message; otherwise it proceeds."""
    _exact_bool(has_previous_error, "previous error")
    _exact_tables()
    if has_previous_error:
        return (K_IO_ERROR, WRITER_PREVIOUS_ERROR)
    return (0, "")


def close_error_message(writer_error):
    """The CloseImpl worker (0x5fce770) builds kIOError with
    'Close of log file failed with error:' + the writer's error
    string when the writer Close fails."""
    _exact_str(writer_error, "writer error")
    _exact_tables()
    return CLOSE_ERROR_PREFIX + writer_error


def close_impl(closed):
    """EnvLogger Close (0x5fcc410) is idempotent: when closed_ is set
    it returns OK without calling CloseImpl; otherwise CloseImpl runs.
    `closed` is the current closed_ flag; returns
    (close_impl_called, closed_after)."""
    _exact_bool(closed, "closed")
    _exact_tables()
    if closed:
        return (False, True)
    return (True, True)  # CloseImpl runs; closed_ becomes set


def autoroll_get_log_level(wrapped_level, own_level):
    """AutoRollLogger slot 8 (0x60552e0): when a wrapped logger is
    present its level is returned, else the own +0x11."""
    _exact_tables()
    if wrapped_level is not None:
        return _byte(wrapped_level, "wrapped log level")
    return _byte(own_level, "own log level")


def autoroll_set_log_level(wrapped_present):
    """AutoRollLogger slot 9 (0x6055280): always stores the level at
    the own +0x11; additionally forwards it to the wrapped logger's
    slot 9 when present.  Returns whether the wrapped logger is
    updated."""
    _exact_bool(wrapped_present, "wrapped present")
    _exact_tables()
    return wrapped_present


def autoroll_close_impl(wrapped_present):
    """AutoRollLogger slot 10 (0x60551d0): when no wrapped logger is
    present the status is OK; otherwise the wrapped logger's Close
    (slot 2, NOT CloseImpl) produces the status."""
    _exact_bool(wrapped_present, "wrapped present")
    _exact_tables()
    return "OK" if not wrapped_present else "delegated to wrapped Close"


def autoroll_get_log_file_size(wrapped_present, wrapped_size):
    """AutoRollLogger slot 6 (0x6057590): null wrapped logger -> 0;
    otherwise the wrapped logger's size."""
    _exact_bool(wrapped_present, "wrapped present")
    _exact_tables()
    if not wrapped_present:
        return 0
    return _qword(wrapped_size, "wrapped file size")


def buffer_growth(capacity, needed):
    """Positive-capacity doubling substep for the selected EnvLogger factory.

    Its successful factory path initializes positive capacity. The caller
    supplies a needed size within this substep's growth domain. Native
    maximum-capacity, alignment, direct-I/O and flush decisions remain
    separate from this bounded arithmetic projection.
    """
    _exact_tables()
    capacity = _exact(capacity, "capacity")
    needed = _exact(needed, "needed")
    if capacity <= 0 or needed < 0:
        raise ValueError("outside the initialized positive-capacity model")
    cap = capacity
    while cap < needed:
        cap *= 2
    return cap


def slot_name(vtable, slot):
    """The C++ name of a Logger vtable slot, or None for an unknown
    slot (slots 11+ are unpinned: see the packet README)."""
    _exact_tables()
    vtable = _qword(vtable, "vtable")
    table = (ENVLOGGER_SLOTS if vtable == ENVLOGGER_VTABLE
             else AUTOROLL_SLOTS if vtable == AUTOROLL_VTABLE else None)
    if table is None or _exact(slot, "slot") not in table:
        return None
    return table[slot][1]


def slot_fn(vtable, slot):
    """The function address of a Logger vtable slot, or None."""
    _exact_tables()
    vtable = _qword(vtable, "vtable")
    table = (ENVLOGGER_SLOTS if vtable == ENVLOGGER_VTABLE
             else AUTOROLL_SLOTS if vtable == AUTOROLL_VTABLE else None)
    if table is None or _exact(slot, "slot") not in table:
        return None
    return table[slot][0]
