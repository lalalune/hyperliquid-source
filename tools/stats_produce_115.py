"""Python model of the node #115 statistics produce path
(RE-001-stats-produce-115).

Models, from the pinned excerpts:
  * StatisticsImpl::ToString 0x6070810 (slot 0xe8 of the
    StatisticsImpl vtable 0x64d2d88): locks the statistics
    mutex at +0x38, reserves 20000 chars, renders one
    "%s COUNT : %lu\\n" line per ticker entry (BSS vector at
    0x6506260) and one "%s P50 : %f P95 : %f P99 : %f P100 :
    %f COUNT : %lu SUM : %lu\\n" line per histogram entry (BSS
    vector at 0x6506240), unlocks, shrinks to fit, returns
    the string.
  * ticker sum 0x6070430: the count for one ticker is the sum
    over 2**shard_bits shards of the u64 at
    shard_base + shard*0xce40 + ticker*8.
  * HistogramData build 0x6070500 + percentiles 0x606bce0:
    a 0x3c8-byte HistogramImpl is allocated per histogram
    entry, the per-shard histograms at
    shard_base + shard*0xce40 + 0x598 + type*0x3c8 are merged
    into it, and the percentile struct is filled. The
    percentile / average / stddev helpers (0x606b500,
    0x606b260, 0x606b540, 0x606b5d0) are NOT pinned whole, so
    their outputs are oracle inputs here: the model pins the
    wiring (which struct field each output lands in, which
    fields the format string prints) exactly as observed.
  * stats emit 0x5d52020: gates on the producer at DB+0x548;
    a null producer emits nothing, otherwise the produce
    call's string is emitted as "[%s:774] STATISTICS:\\n %s".
  * statistics shared_ptr copy site in 0x5d57770: the
    destination's +0x548/+0x550 pair is copied from the
    source's +0x2b8/+0x2c0 via the shared_ptr copy helper
    0x5d35c00 (control pointer copied, use count at +8
    bumped by one).

Conventions: counts are u64 (masked to 64 bits); doubles are
Python floats; the "%f" formatting is C's six-decimal form.
A LengthError is raised when a line would exceed the
0x3fffffffffffffff remaining-capacity check the binary
performs before each append.
"""

import math

MAX_LEN = 0x3FFFFFFFFFFFFFFF
RESERVE = 0x4E20  # 20000, the reserve(0x4e20) in ToString
SNPRINTF_BUF = 0xC8  # 200-byte stack buffer at rsp+0x70 (max 199 chars + NUL)
SNPRINTF_MAX = SNPRINTF_BUF - 1  # 0xc7

TICKER_FORMAT = "%s COUNT : %lu\n"
HISTOGRAM_FORMAT = "%s P50 : %f P95 : %f P99 : %f P100 : %f COUNT : %lu SUM : %lu\n"
EMIT_FORMAT = "[%s:774] STATISTICS:\n %s"
EMIT_FILE = "db/db_impl/db_impl.cc"

SHARD_STRIDE = 0xCE40
HISTOGRAM_BASE = 0x598
HISTOGRAM_SIZE = 0x3C8


class LengthError(Exception):
    pass


def _is_null_qword(value):
    return value is None or (type(value) is int and (value & 0xFFFFFFFFFFFFFFFF) == 0)


def _exact(value, name, mask=0xFFFFFFFFFFFFFFFF):
    # A native field read exactly: bool/float spellings never alias.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _double(value, name):
    # A native double field: bool spellings never alias 1.0.
    # Identity, not membership: a metaclass __eq__ can lie and pass a
    # `type(value) in (int, float)` check for a foreign object spelling
    # the double through __float__. An exact int past the double range
    # has no double spelling either, so refuse it with ValueError
    # instead of float()'s bare OverflowError (cf. the same guard in
    # group_report_formatter_115._double).
    if type(value) is not int and type(value) is not float:
        raise ValueError("%s must be a number" % name)
    try:
        return float(value)
    except OverflowError:
        raise ValueError("%s is outside the double range" % name)


def _format_f(x):
    # glibc __snprintf_chk("%f") prints "-nan" for negative-sign QNaN
    # (0x6070971), whereas Python "%f" prints "nan" (affecting both the
    # formatted text and the 0xc7 byte-length gate at 0x6070978).
    x = _double(x, "value")
    if math.isnan(x):
        return "-nan" if math.copysign(1.0, x) < 0 else "nan"
    if math.isinf(x):
        return "inf" if x > 0 else "-inf"
    return "%.6f" % x


def _byte_len(text):
    if type(text) is not str:
        raise ValueError("text must be an exact string")
    return len(text.encode("utf-8", errors="surrogateescape"))


def _c_string(text):
    """Truncate at the first NUL byte, matching C %s / strlen@plt on char*.

    The %s operand is std::string text: only an exact str spells it,
    and a lone surrogate has no UTF-8 encoding, so it would crash raw
    on the byte-length gate's encode instead of refusing. Anything
    else used to fall through to Python's %s, fabricating a ticker /
    histogram name from its repr (123 -> "123", True -> "True",
    b"x" -> "b'x'", None -> "None")."""
    if type(text) is not str:
        raise ValueError("name must be an exact string")
    try:
        text.encode()
    except UnicodeEncodeError:
        raise ValueError("name must be UTF-8 encodable")
    return text.split("\x00", 1)[0]


def _append(out, line):
    """The binary's _M_append gate: remaining capacity is
    0x3fffffffffffffff - byte_len(out); a longer line throws."""
    if type(out) is not str or type(line) is not str:
        raise ValueError("append operands must be exact strings")
    if _byte_len(line) > MAX_LEN - _byte_len(out):
        raise LengthError("basic_string: _M_append")
    return out + line


def ticker_sum(shards, shard_bits, ticker):
    """0x6070430: sum over 2**shard_bits shards of the u64 at
    shard_base + shard*0xce40 + ticker*8. `shards` is a list of
    dicts {ticker: count}; missing entries count as 0."""
    if type(shard_bits) is not int or shard_bits < 0:
        raise ValueError("shard_bits must be an exact non-negative integer")
    # 0x6070434: mov %esi,%esi zero-extends the uint32_t ticker id.
    ticker = _exact(ticker, "ticker", 0xFFFFFFFF)
    if type(shards) not in (list, tuple):
        raise ValueError("shards must be an exact list/tuple")
    total = 0
    # 0x607046e..0x6070471: mov 0x68(%rdi),%ecx; shl %cl,%rax masks shift count by 0x3f.
    for shard in range(1 << (shard_bits & 0x3F)):
        # Shard keys are ticker ids: a bool/float key hashes and
        # compares equal to the exact ticker, so scan keys exactly
        # instead of using dict membership.
        if type(shards[shard]) is not dict:
            raise ValueError("shard must be an exact dict")
        for key, count in shards[shard].items():
            if type(key) is not int:
                raise ValueError("ticker key must be an exact integer")
            if key & 0xFFFFFFFF == ticker:
                total += _exact(count, "ticker count")
    return total & 0xFFFFFFFFFFFFFFFF


def ticker_line(name, count):
    """One ticker line, truncated to 199 UTF-8 bytes as
    snprintf(buf, 0xc8, ...) at 0x60708ad..0x60708cb formats it before
    strlen/_M_append."""
    # 0x60708a3..0x60708c3 passes const char* to __snprintf_chk("%s ..."),
    # stopping at the first NUL byte.
    line = TICKER_FORMAT % (_c_string(name), _exact(count, "count"))
    raw = line.encode("utf-8")
    if len(raw) <= SNPRINTF_MAX:
        return line
    return raw[:SNPRINTF_MAX].decode("utf-8", errors="surrogateescape")


def histogram_data(p50, p95, p99, average, stddev, p100, count, sum_, min_):
    """The 9-field percentile struct 0x606bce0 fills at the
    stack slot (offsets observed, not assumed):
    +0x00 P50, +0x08 P95, +0x10 P99, +0x18 average,
    +0x20 stddev, +0x28 P100, +0x30 count (u64),
    +0x38 sum (u64), +0x40 min (double)."""
    return {
        "p50": _double(p50, "p50"), "p95": _double(p95, "p95"),
        "p99": _double(p99, "p99"),
        "average": _double(average, "average"),
        "stddev": _double(stddev, "stddev"),
        "p100": _double(p100, "p100"),
        "count": _exact(count, "count"),
        "sum": _exact(sum_, "sum"), "min": _double(min_, "min"),
    }


def histogram_line(name, data):
    """One histogram line: only P50/P95/P99/P100/count/sum are
    printed; average, stddev and min are computed but not
    printed by this format."""
    # The data is the documented 9-field percentile struct: extra
    # keys hid beside it and a dict subclass spelled the printed
    # fields. average/stddev/min stay unread by this format, so
    # only undocumented keys refuse.
    if type(data) is not dict or any(
            type(key) is not str for key in data) or not (
            set(data) <= {"p50", "p95", "p99", "average", "stddev",
                          "p100", "count", "sum", "min"}):
        raise ValueError("histogram data carries undocumented keys")
    # 0x607092f..0x6070971 passes const char* to __snprintf_chk("%s ..."),
    # so %s stops at the first NUL byte before the 0xc7 length gate.
    line = "%s P50 : %s P95 : %s P99 : %s P100 : %s COUNT : %d SUM : %d\n" % (
        _c_string(name),
        _format_f(_double(data["p50"], "p50")),
        _format_f(_double(data["p95"], "p95")),
        _format_f(_double(data["p99"], "p99")),
        _format_f(_double(data["p100"], "p100")),
        _exact(data["count"], "count"),
        _exact(data["sum"], "sum"),
    )
    # 0x6070978..0x607097d: cmp $0xc7,%eax; ja 0x60709ac skips _M_append
    # whenever snprintf reports >= 200 bytes (0xc8-byte stack buffer).
    if len(line.encode("utf-8")) > SNPRINTF_MAX:
        return ""
    return line


def statistics_to_string(tickers, histograms, shard_bits):
    """0x6070810 end to end. `tickers` is a list of
    (name, ticker_id, shards); `histograms` is a list of
    (name, hist_type, shards, percentile_oracle) where
    percentile_oracle is a callable returning a histogram_data
    dict for the merged histogram. Returns the string. The
    mutex lock/unlock bracketing is recorded on the trace
    list returned second."""
    if type(tickers) not in (list, tuple) \
            or type(histograms) not in (list, tuple):
        raise ValueError("tickers/histograms must be exact lists/tuples")
    trace = ["lock:+0x38"]
    out = ""
    for entry in tickers:
        if type(entry) not in (list, tuple) or len(entry) != 3:
            raise ValueError("ticker entry must be an exact triple")
        name, ticker_id, shards = entry
        out = _append(out, ticker_line(name, ticker_sum(shards, shard_bits, ticker_id)))
    for entry in histograms:
        if type(entry) not in (list, tuple) or len(entry) != 4:
            raise ValueError("histogram entry must be an exact quadruple")
        name, hist_type, shards, oracle = entry
        if not callable(oracle):
            raise ValueError("percentile oracle must be callable")
        data = oracle(hist_type, shards)
        line = histogram_line(name, data)
        if line:
            out = _append(out, line)
    trace.append("unlock:+0x38")
    return out, trace


def stats_emit(producer, file=EMIT_FILE):
    """0x5d52020: null producer -> no emit (empty string, no
    record). Otherwise the produce call's string is emitted
    with the db_impl.cc:774 format. `producer` is None or the
    string the slot-0xe8 callee produced."""
    if _is_null_qword(producer):
        return None
    # 0x5d52058..0x5d52078 passes file (%rcx) and producer.c_str() (%r8)
    # as C strings to the "[%s:774] STATISTICS:\n %s" formatter.
    return EMIT_FORMAT % (_c_string(file), _c_string(producer))


def shared_ptr_copy(dst, src):
    """0x5d35c00: copy the control pointer, bump the control's
    use count at +8 by one (plain addl when single-threaded,
    lock addl otherwise). `dst`/`src` are dicts with keys
    'ptr' and 'control' (a dict with 'use_count'); a null
    control is copied without a bump. The helper overwrites
    the destination slot without releasing its old control,
    which matches copy-construction into fresh storage.
    Returns the new use count, or None when there is no
    control."""
    # dst/src/control are the documented plain records: a dict
    # subclass or a str-subclass/foreign key spells a slot the
    # copy never modelled, and a non-dict control crashes raw.
    # The pointer is a qword, read at native width like every
    # other field here. Validate everything (the use count is
    # the dword at control+8, addl) before overwriting dst so
    # a refused spelling changes nothing; a missing documented
    # field keeps its KeyError.
    for record, name, allowed in (
            (dst, "dst", {"ptr", "control"}),
            (src, "src", {"ptr", "control"})):
        if type(record) is not dict or any(
                type(key) is not str for key in record) or not (
                set(record) <= allowed):
            raise ValueError("%s must be an exact ptr/control dict" % name)
    ptr = _exact(src["ptr"], "ptr")
    control = src["control"]
    if _is_null_qword(control):
        control = None
    new_count = None
    if control is not None:
        if type(control) is not dict or any(
                type(key) is not str for key in control) or not (
                set(control) <= {"use_count"}):
            raise ValueError("control must be an exact use_count dict")
        new_count = (_exact(control["use_count"], "use count",
                            0xFFFFFFFF) + 1) & 0xFFFFFFFF
    dst["ptr"] = ptr
    dst["control"] = control
    if control is None:
        return None
    control["use_count"] = new_count
    return new_count


def stats_copy_site(dst, src):
    """The statistics copy site in 0x5d57770 (0x5d58249..0x5d5828c):
    dst+0x548 = src+0x2b8 (raw pointer), dst+0x550 = src+0x2c0
    (control) via shared_ptr_copy, plus the adjacent 16-byte
    copy dst+0x530..0x540 = src+0x2a0..0x2b0 and the bool
    dst+0x540 = src+0x2b0. `dst`/`src` are dicts keyed by
    offset holding ints; the control is a dict with
    'use_count'. Returns the use count after the copy."""
    # Offset keys are native field addresses: a float key such as
    # 672.0 hashes and compares equal to 0x2a0, so refuse any
    # non-exact key before reading through it.
    if type(dst) is not dict or type(src) is not dict or any(
            type(key) is not int for key in dst):
        raise ValueError("dst/src must be exact offset dicts")
    for key in src:
        if type(key) is not int:
            raise ValueError("src offset key must be an exact integer")
    # Validate every copied field before the first dst store.
    qword530 = _exact(src[0x2A0], "src+0x2a0")
    qword538 = _exact(src[0x2A8], "src+0x2a8")
    byte540 = _exact(src[0x2B0], "src+0x2b0", 0xFF)
    ptr = _exact(src[0x2B8], "src+0x2b8")
    ctrl = src[0x2C0]
    if _is_null_qword(ctrl):
        ctrl = None
    if ctrl is not None:
        if type(ctrl) is not dict or any(
                type(key) is not str for key in ctrl) or not (
                set(ctrl) == {"use_count"}):
            raise ValueError("control must be an exact use_count dict")
        _exact(ctrl["use_count"], "use count", 0xFFFFFFFF)
    dst[0x530] = qword530
    dst[0x538] = qword538
    dst[0x540] = byte540
    raw = {"ptr": ptr, "control": ctrl}
    dst_slot = {"ptr": dst.get(0x548), "control": dst.get(0x550)}
    use = shared_ptr_copy(dst_slot, raw)
    dst[0x548] = dst_slot["ptr"]
    dst[0x550] = dst_slot["control"]
    return use


def histogram_delete_check(slot1, known=0x5D8B3B0):
    """The ToString delete check: the histogram object's
    vtable slot 1 is compared against the GOT slot 0x64ed2f0
    (which holds 0x5d8b3b0). Equal -> plain sized delete of
    0x3c8 bytes; different -> virtual call of slot 1."""
    return "direct" if _exact(slot1, "slot 1") == _exact(known, "known slot") else "virtual"
