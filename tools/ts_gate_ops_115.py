"""Model of node #115's timestamp-gated SliceParts WriteBatch operations.

Reconstruction of the pipeline pinned by
research/work-items/RE-001-ts-gate-ops-115/ (RE-001):

  wrapper (timestamp-size gate 0x5e882b0)
    -> implementation (builds a rocksdb::WriteBatch on the stack)
    -> middle callee (a WriteBatch vtable function: resolves the
       column family, validates the timestamp slice, appends one
       record built from Slice parts)
    -> virtual slot 0xe0 on the rsi-object (the DB write dispatch)
    -> batch destructor

The five operations are Put, Delete, SingleDelete, DeleteRange
and Merge. They are the timestamp-enabled counterparts of the
six operations in PR #3209: where #3209's guard 0x5d58810
rejects a column family that ENABLES timestamp, this gate
0x5e882b0 rejects one that does NOT enable it (or whose size
mismatches the caller's). Each operation appends exactly one
record to the batch rep_ string, built from Slice parts:

  Put / Merge:    key parts [key1, timestamp], value parts [value]
  Delete / SingleDelete: key parts [key1, timestamp]
  DeleteRange:    key parts [key1, timestamp],
                  end-key parts [end1, timestamp]

The timestamp slice's length must equal the column family's
timestamp size (checked twice: by the gate against the
caller's slice, and by the middle's resolver 0x5fb6910).
A record is:

  [type byte][varint32 column-family id, only when cf_id != 0]
  [varint32 key length][key-part bytes]
  [varint32 value length][value bytes]   (Put, Merge only;
   DeleteRange carries an end key instead of a value)

Record types (rocksdb ValueType), default-CF / with-CF:
  Put          0x01 / 0x05    Delete       0x00 / 0x04
  SingleDelete 0x07 / 0x08    Merge        0x02 / 0x06
  DeleteRange  0x0f / 0x0e

A fresh batch rep_ is 12 NUL bytes: an 8-byte sequence number
(0) followed by a 4-byte record count (0). The implementations
pass the resolved timestamp size into the constructor, stored
at batch+0x38; the middles set batch+0x22 = 1. (Contrast
PR #3209: its implementations passed ts_size 0 and its
middles set batch+0x21/+0x22 = 0x0101.)

Status is the 16-byte layout pinned by PR #3202: code at +0x00
(u16), subcode at +0x02 (u32), message pointer at +0x08.
Codes used here: 0 OK, 4 InvalidArgument.

Error paths pinned from the binary:
  * gate, factory null:
    InvalidArgument "column family handle cannot be null".
  * gate, resolved timestamp size 0:
    InvalidArgument "cannot call this method on column family
    <name> that does not enable timestamp".
  * gate, size mismatch:
    InvalidArgument "Timestamp sizes mismatch: expect <cf size>,
    <caller size> given".
  * gate, flag != 0 and the low-watermark string is non-empty
    and the resolved object's slot 0xc8 is not the always-OK
    stub 0x5d48400 and that slot returns < 0:
    InvalidArgument "Read timestamp: <hex(ts)> is smaller than
    full_history_ts_low: <hex(low)>". The hex is UPPERCASE.
    No in-binary caller passes a nonzero flag (all five
    wrappers xor ecx first), so this branch is modelled from
    the gate disassembly only.
  * resolver 0x5fb6910, cf_obj null:
    InvalidArgument "column family handle cannot be null".
  * resolver, *(P+0x28) == 0: InvalidArgument "timestamp disabled".
  * resolver, size mismatch:
    InvalidArgument "timestamp size mismatch".
  * middle, resolver code != 0: the resolver Status is
    propagated into out.

Unknowns (recorded, not modelled): what the virtual slot 0xe0
dispatch does with the batch (the model records the dispatch
call: the DB object, the batch rep_ and the operation); the
full internals of the five inner appenders (their record-type
bytes are pinned, but the length-encoding, count bump and hash
epilogue are not resolved, so the model treats the inner as
appending the pinned record shape); the exact object
identities behind the wrapper/impl argument slots; which
concrete column-family names occur at runtime.
"""
from types import MappingProxyType


def _exact_int_value(value):
    # int(1.9) truncates to 1 and int(True) is 1, so an
    # inexact or bool field reads as the integer it does
    # not spell instead of refusing like any other
    # malformed numeric field.
    if type(value) in (bool, float):
        raise TypeError('numeric field is not an exact integer')
    if type(value) is str:
        text = value[1:] if value[:1] in ('+', '-') else value
        if not text or any(c not in '0123456789' for c in text):
            raise ValueError('numeric text is not an exact decimal spelling')
    return int(value)


OK = 0
NOT_SUPPORTED = 3
INVALID_ARGUMENT = 4

NO_CF_HANDLE_MSG = "column family handle cannot be null"
NO_TIMESTAMP_PREFIX = "cannot call this method on column family "
NO_TIMESTAMP_SUFFIX = " that does not enable timestamp"
TS_MISMATCH_PREFIX = "Timestamp sizes mismatch: expect "
TS_DISABLED_MSG = "timestamp disabled"
TS_SIZE_MISMATCH_MSG = "timestamp size mismatch"
READ_TS_PREFIX = "Read timestamp: "
READ_TS_SUFFIX = " is smaller than full_history_ts_low: "

OPS = ("put", "delete", "singledelete", "deleterange", "merge")

# WriteBatch vtable slots (base 0x64cd498, slot 0 = destructor).
VTABLE_ADDR = 0x64CD498
TYPEINFO_NAME = "rocksdb::WriteBatch"
MIDDLE_SLOTS = MappingProxyType({"put": 4, "delete": 15, "singledelete": 20,
                "deleterange": 25, "merge": 10})
# Record types (rocksdb ValueType): (default-CF, with-CF).
# Pinned dispatch table: read-only (see RECORD_TYPES use in
# append_record); a caller must not rewrite it between ops.
RECORD_TYPES = MappingProxyType({"put": (0x01, 0x05), "delete": (0x00, 0x04),
                "singledelete": (0x07, 0x08),
                "deleterange": (0x0F, 0x0E), "merge": (0x02, 0x06)})
# The always-OK stub the gate compares slot 0xc8 against.
OK_STUB = 0x5D48400

# Gate / resolver / middle / implementation addresses.
GATE = 0x5E882B0
RESOLVER = 0x5FB6910
HEX_HELPER = 0x61C7E30
NIBBLE = 0x61C7DA0
STATUS_BUILDER = 0x61CF670
DEFAULT_GETTER = 0x5D48510
WRAPPERS = MappingProxyType({"put": 0x5E94800, "delete": 0x5E95040,
            "singledelete": 0x5E95560, "deleterange": 0x5E95AC0,
            "merge": 0x5E960A0})
IMPLS = MappingProxyType({"put": 0x5E94690, "delete": 0x5E94EE0,
         "singledelete": 0x5E95400, "deleterange": 0x5E95950,
         "merge": 0x5E95F30})
MIDDLES = MappingProxyType({"put": 0x5FBF7D0, "delete": 0x5FC04F0,
           "singledelete": 0x5FC11E0, "deleterange": 0x5FC2080,
           "merge": 0x5FC4220})
INNERS = MappingProxyType({"put": 0x5FBF0B0, "delete": 0x5FBFF40,
          "singledelete": 0x5FC0C30, "deleterange": 0x5FC1980,
          "merge": 0x5FC3B00})


MASK64 = (1 << 64) - 1


def _is_null_qword(value):
    return value is None or (type(value) is int and (value & MASK64) == 0)


def _exact(value, name, mask=MASK64):
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _text(value, name):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % name)
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("%s must be exact text" % name)
    return value


def _bytes(value, name):
    # Exact buffers only: a bytes/bytearray subclass can spell
    # slice/low-watermark contents its stored bytes never held.
    if type(value) in (bytes, bytearray):
        return bytes(value)
    if type(value) is memoryview:
        if value.ndim != 1 or not value.c_contiguous:
            # cast("B") flattens a multi-dimensional (or 0-d)
            # C-contiguous view into a 1-D byte string nobody
            # supplied flat; only a contiguous 1-D view spells
            # the buffer (a wide-format 1-D view still measures
            # in underlying bytes).
            raise ValueError("%s must be a contiguous byte buffer" % name)
        try:
            return value.cast("B").tobytes()
        except (TypeError, ValueError):
            raise ValueError("%s must be a contiguous byte buffer" % name)
    raise ValueError("%s must be a bytes-like buffer" % name)


def _ts_size(value):
    # Timestamp size is a size_t count at +0x28.
    if type(value) is not int or value < 0:
        raise ValueError("timestamp size must be an exact count")
    return value & ((1 << 64) - 1)


def _exact_op(op):
    # The operation is one of the five pinned names. Membership
    # alone is shape-blind: a str subclass spelling "put" aliases
    # the pinned op (and is recorded as-is in dispatches), and an
    # unhashable spelling raises TypeError instead of the model's
    # ValueError.
    if type(op) is not str or op not in RECORD_TYPES:
        raise ValueError("unknown operation %r" % (op,))
    return op


def _slice_data(value, name):
    # A Slice is the {ptr, len} view itself: exact type, read
    # once into a snapshot. A subclass could override __len__ or
    # make .data a property, so the gate/resolver length check
    # and the bytes actually appended could disagree.
    if type(value) is not Slice:
        raise ValueError("%s must be an exact Slice" % name)
    return _bytes(value.data, name)


class Status:
    """The 16-byte Status: code u16 +0x00, subcode u32 +0x02,
    message pointer +0x08 (modelled as a str or None)."""

    def __init__(self, code=OK, subcode=0, message=None):
        self.code = _exact(code, "status code", 0xFFFF)
        self.subcode = _exact(subcode, "status subcode", 0xFFFFFFFF)
        self.message = (None if _is_null_qword(message)
                        else _text(message, "status message"))

    def ok(self):
        # 0x5e9484d / 0x5e94720 / 0x5fbf812: cmpb $0x0 checks only the low code byte.
        return (_exact(self.code, "status code", 0xFFFF) & 0xFF) == OK

    def copy(self):
        # The wrappers deep-copy a failure message through the strdup
        # helper 0x61cf610, which sizes the copy with strlen
        # (0x61cf621): bytes from the first NUL on are not copied.
        return Status(self.code, self.subcode,
                      None if _is_null_qword(self.message)
                      else _text(self.message,
                                 "status message").split("\x00", 1)[0])

    def __repr__(self):
        return "Status(code=%d, subcode=%d, message=%r)" % (
            self.code, self.subcode, self.message)


def invalid_argument(message):
    return Status(INVALID_ARGUMENT, 0, _text(message, "message"))


class Slice:
    """A {ptr, len} view; the model holds the bytes directly."""

    def __init__(self, data=b""):
        self.data = _bytes(data, "slice data")

    def __len__(self):
        return len(self.data)

    def __repr__(self):
        return "Slice(%r)" % self.data


def nibble(value):
    """The 0x61c7da0 helper: 0-9 -> '0'+n, else 'A'+n-10."""
    if type(value) is not int or not 0 <= value <= 15:
        raise ValueError("nibble out of range: %r" % (value,))
    if value <= 9:
        return chr(ord("0") + value)
    return chr(ord("A") + value - 10)


def hex_or_copy(data, hex_flag):
    """The 0x61c7e30 helper: hex_flag 0 copies the bytes
    verbatim; nonzero returns UPPERCASE hex, high nibble first."""
    data = _bytes(data, "hex data")
    if type(hex_flag) is bool:
        hex_flag = _exact_int_value(hex_flag)
    if _exact(hex_flag, "hex flag", 0xFF) == 0:
        return data
    out = []
    for byte in data:
        out.append(nibble(byte >> 4))
        out.append(nibble(byte & 0xF))
    return "".join(out).encode("ascii")


class Resolved:
    """The object factory slot 0x28 returns: +0x28 is the
    column family's timestamp size (0 = timestamp disabled),
    and slot 0xc8 is the read-timestamp validator (the
    always-OK stub 0x5d48400, or a callable)."""

    def __init__(self, ts_size, slot_c8=OK_STUB):
        self.ts_size = _ts_size(ts_size)
        if not callable(slot_c8):
            slot_c8 = _exact(slot_c8, "slot 0xc8")
        self.slot_c8 = slot_c8


class Factory:
    """The factory object behind the gate/impl calls:
    slot 0x28 resolves the column family, slot 0x10 names it,
    slot 0x30 yields the low-watermark string, slot 0x3e8 is
    the default getter whose slot 0x28 gives the default
    timestamp size."""

    def __init__(self, resolved, name="", low=b"",
                 default_ts_size=None):
        if type(resolved) is not Resolved:
            raise ValueError("resolved must be a Resolved object")
        self.resolved = resolved
        self.name = _text(name, "column family name")
        self.low = _bytes(low, "low watermark")
        self.default_ts_size = _ts_size(
            resolved.ts_size if default_ts_size is None
            else default_ts_size)

    def describe(self):
        if type(self.resolved) is not Resolved:
            raise ValueError("resolved must be a Resolved object")
        _ts_size(self.resolved.ts_size)
        return self.resolved

    def cf_name(self):
        return _text(self.name, "column family name")

    def low_string(self):
        return _bytes(self.low, "low watermark")


class CfObj:
    """The column-family object behind the resolver and the
    middles: slot 0x28 gives P with +0x28 the timestamp size,
    slot 0x18 returns the CF id."""

    def __init__(self, ts_size, cf_id=0):
        self.ts_size = _ts_size(ts_size)
        self.cf_id = _cf_id(cf_id)

    def describe(self):
        _ts_size(self.ts_size)
        return self

    def cf_id_of(self):
        return _cf_id(self.cf_id)


def gate(factory, ts_slice, flag):
    """The gate 0x5e882b0(out, factory, ts_slice, flag)."""
    if _is_null_qword(factory):
        return invalid_argument(NO_CF_HANDLE_MSG)
    if type(factory) is not Factory:
        raise ValueError("gate needs a Factory and a timestamp Slice")
    resolved = factory.describe()
    ts = _ts_size(resolved.ts_size)
    if ts == 0:
        return invalid_argument(
            NO_TIMESTAMP_PREFIX + factory.cf_name() +
            NO_TIMESTAMP_SUFFIX)
    ts_data = _slice_data(ts_slice, "timestamp slice")
    if ts != len(ts_data):
        return invalid_argument(
            "%s%d, %d given" % (TS_MISMATCH_PREFIX, ts, len(ts_data)))
    if type(flag) is bool:
        flag = int(flag)
    flag = _exact(flag, "gate flag", 0xFF)
    if not flag:
        return Status()
    low = factory.low_string()
    if len(low) == 0:
        return Status()
    slot = resolved.slot_c8
    if not callable(slot):
        if _exact(slot, "slot 0xc8") == OK_STUB:
            return Status()
        raise ValueError("slot 0xc8 must be callable or the OK stub")
    result = slot(resolved, ts_slice, low)
    if type(result) is not int:
        raise ValueError("validator must return an exact integer")
    # 0x5e88d43 tests EAX, then jns checks bit 31.
    if (result & 0x80000000) == 0:
        return Status()
    # 0x5e88e3f..0x5e88e50 & 0x5e88f04: std::endl widens 0x0a ('\n') and
    # puts/flushes it into the stringstream before stringbuf::str() (0x5e88e90).
    return invalid_argument(
        READ_TS_PREFIX + hex_or_copy(ts_data, 1).decode("ascii") +
        READ_TS_SUFFIX + hex_or_copy(low, 1).decode("ascii") + "\n")


def resolve(cf_obj, ts_slice):
    """The resolver 0x5fb6910(out, cf_obj, ts_slice)."""
    if _is_null_qword(cf_obj):
        return invalid_argument(NO_CF_HANDLE_MSG)
    if not isinstance(cf_obj, CfObj):
        raise ValueError("resolver needs a CfObj and a timestamp Slice")
    resolved = cf_obj.describe()
    ts = _ts_size(resolved.ts_size)
    if ts == 0:
        return invalid_argument(TS_DISABLED_MSG)
    ts_data = _slice_data(ts_slice, "timestamp slice")
    if ts != len(ts_data):
        return invalid_argument(TS_SIZE_MISMATCH_MSG)
    return Status()


def _cf_id(value):
    # A cf id is an unsigned dword argument, not a stored field:
    # negative spellings refuse instead of wrapping huge.
    if type(value) is int and value < 0:
        raise ValueError("column family id must not be negative")
    return _exact(value, "column family id", 0xFFFFFFFF)


def put_varint32(value):
    """Unsigned LEB128, as the inner appenders encode lengths."""
    if type(value) is int and value < 0:
        raise ValueError("varint32 of negative value")
    value = _exact(value, "varint32 value", 0xFFFFFFFF)
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


class WriteBatch:
    """A rocksdb::WriteBatch as the implementations build it:
    rep_ starts as 12 NUL bytes, +0x38 holds the timestamp
    size, +0x22 is set to 1 by the middles, +0x24 is the
    flags word (not modelled per-op here; the record append
    is modelled in append_record)."""

    def __init__(self, ts_size=0, protector=None):
        self.rep = bytearray(b"\x00" * 12)
        self.ts_size = _ts_size(ts_size)
        self.protector = protector
        self.flag_22 = 0
        self.destroyed = False
        self.records = []

    def _live(self):
        if type(self.destroyed) is not bool:
            raise ValueError("batch destroyed flag must be exact")
        if self.destroyed:
            raise ValueError("batch already destroyed")
        return self

    def _rep(self):
        if type(self.rep) is not bytearray or len(self.rep) < 12:
            raise ValueError("batch rep must hold the 12-byte header")
        return self.rep

    def sequence(self):
        return int.from_bytes(self._rep()[0:8], "little")

    def count(self):
        return int.from_bytes(self._rep()[8:12], "little")

    def append_record(self, op, cf_id, key_parts, value_parts=None,
                      end_parts=None):
        """The inner appender's pinned record shape (the
        length-encoding, count bump and hash epilogue are the
        inner's internals; the model records the parts)."""
        # Op, cf id and every part validate before rep_ or the
        # record count moves.
        op = _exact_op(op)
        cf_id = _cf_id(cf_id)
        def joined(parts, name):
            # Parts are the pinned Slice-parts array: an exact
            # list/tuple of exact Slices. A dict/generator/other
            # iterable would alias the array (consuming a
            # generator, reading dict keys) instead of refusing.
            if type(parts) not in (list, tuple):
                raise ValueError("%s parts are required" % name)
            return b"".join(
                _slice_data(part, name + " part") for part in parts)
        key = joined(key_parts, "key")
        value = joined(value_parts, "value") \
            if op in ("put", "merge") else None
        end = joined(end_parts, "end key") \
            if op == "deleterange" else None
        self._live()
        self._rep()
        if type(self.records) is not list:
            raise ValueError("records must be the exact record list")
        default, with_cf = RECORD_TYPES[op]
        type_byte = with_cf if cf_id != 0 else default
        record = bytearray()
        record.append(type_byte)
        if cf_id != 0:
            record += put_varint32(cf_id)
        record += put_varint32(len(key))
        record += key
        if value is not None:
            record += put_varint32(len(value))
            record += value
        elif end is not None:
            record += put_varint32(len(end))
            record += end
        self.rep += record
        self.records.append(bytes(record))
        count = (self.count() + 1) & 0xFFFFFFFF
        self.rep[8:12] = count.to_bytes(4, "little")
        return bytes(record)

    def destroy(self):
        self.destroyed = True


def middle(op, batch, cf_obj, key1, ts_slice, extra=None):
    """A SliceParts middle: resolve, set batch+0x22, read the
    CF id from slot 0x18, build the Slice-parts arrays and
    append one record to the impl's batch. Returns
    (status, record|None). extra is the value slice
    (put/merge) or the end-key slice (deleterange)."""
    op = _exact_op(op)
    if type(batch) is not WriteBatch:
        raise ValueError("middle needs a WriteBatch and key Slice")
    batch._live()
    status = resolve(cf_obj, ts_slice)
    if not status.ok():
        return status, None
    _slice_data(key1, "key slice")
    if op in ("put", "merge", "deleterange"):
        _slice_data(extra, "extra slice")
    batch._rep()
    if type(batch.records) is not list:
        raise ValueError("records must be the exact record list")
    # All five middles store +0x22 before the +0x18 id callback.
    # Restore it only on refusal of a malformed model id.
    previous = batch.flag_22
    batch.flag_22 = 1
    try:
        cf_id = _cf_id(cf_obj.cf_id_of())
    except ValueError:
        batch.flag_22 = previous
        raise
    key_parts = [key1, ts_slice]
    if op in ("put", "merge"):
        record = batch.append_record(op, cf_id, key_parts, [extra])
    elif op == "deleterange":
        record = batch.append_record(op, cf_id, key_parts,
                                     end_parts=[extra, ts_slice])
    else:
        record = batch.append_record(op, cf_id, key_parts)
    return Status(), record


class DbStub:
    """The slot 0xe0 dispatch target: records the dispatch
    instead of performing a real DB write (the callee identity
    is not resolved from the file)."""

    def __init__(self, write_status=None):
        self.dispatches = []
        if write_status is not None and type(write_status) is not Status:
            raise ValueError("write_status must be a Status or None")
        self.write_status = write_status

    def write(self, out, batch, op):
        op = _exact_op(op)
        if type(out) is not Status \
                or type(batch) is not WriteBatch:
            raise ValueError("dispatch needs Status/WriteBatch/op")
        batch._live()
        if type(self.dispatches) is not list:
            raise ValueError("dispatches must be the exact list")
        self.dispatches.append(
            (op, bytes(batch._rep()), _ts_size(batch.ts_size)))
        if self.write_status is not None:
            # Slot 0xe0 writes sret out itself: no strdup on this path.
            return Status(self.write_status.code,
                          self.write_status.subcode,
                          self.write_status.message)
        return Status()


def run_operation(op, factory, cf_obj, ts_slice, key1, extra=None,
                  flag=0, db=None):
    """The full wrapper -> gate -> impl -> middle -> dispatch
    pipeline. Returns (out Status, batch|None, db)."""
    op = _exact_op(op)
    if db is None:
        db = DbStub()
    if type(db) is not DbStub:
        raise ValueError("db must be a DbStub")
    out = Status()
    gate_status = gate(factory, ts_slice, flag)
    if not gate_status.ok():
        return gate_status.copy(), None, db
    # Implementation: default timestamp size via slot 0x3e8
    # then slot 0x28 then *(result+0x28).
    ts_size = _ts_size(factory.default_ts_size)
    batch = WriteBatch(ts_size=ts_size,
                       protector=getattr(cf_obj, "protector", None))
    status, _record = middle(op, batch, cf_obj, key1, ts_slice, extra)
    if not status.ok():
        out = status.copy()
        batch.destroy()
        return out, batch, db
    # 0x5e94736 (call *0xe0(%rax)): slot 0xe0 writes directly into sret out (%rbp).
    out = db.write(out, batch, op)
    batch.destroy()
    return out, batch, db
