"""Model of node #115's six timestamp-guarded WriteBatch operations.

Reconstruction of the pipeline pinned by
research/work-items/RE-001-writebatch-ops-115/ (RE-001):

  wrapper (timestamp guard 0x5d58810, PR #3202)
    -> implementation (builds a rocksdb::WriteBatch on the stack)
    -> middle callee (a WriteBatch vtable function: resolves the
       column family, validates, appends one record)
    -> virtual slot 0xe0 on the rsi-object (the DB write dispatch)
    -> batch destructor

The six operations are Put, PutEntity, Delete, SingleDelete,
DeleteRange and Merge. Each appends exactly one record to the
batch rep_ string. A record is:

  [type byte][varint32 column-family id, only when cf_id != 0]
  [varint32 key length][key bytes + ts_size NUL bytes]
  [varint32 value length][value bytes]   (Put, Merge, PutEntity only)
  [varint32 end_key length][end_key bytes + ts_size NUL bytes]   (DeleteRange only)

The key bytes carry a timestamp suffix: when the column
family's timestamp size is nonzero, the middle builds a
zero-filled string of that size and the inner appender
writes the key as key bytes followed by ts_size NUL bytes
(and for DeleteRange, appends the same ts_size NUL bytes to
end_key as well, passing two 2-part SliceParts to
0x5fc1980). When the timestamp size is 0, the middle calls
the tail callee instead, which writes the same record type
with the plain key(s). PutEntity never takes a timestamp: its
middle returns InvalidArgument when the timestamp size is
nonzero, and its inner is the plain-key path.

Record types (rocksdb ValueType), default-CF / with-CF:
  Put          0x01 / 0x05    Delete       0x00 / 0x04
  SingleDelete 0x07 / 0x08    Merge        0x02 / 0x06
  DeleteRange  0x0f / 0x0e    PutEntity    0x16 / 0x17

A fresh batch rep_ is 12 NUL bytes: an 8-byte sequence number
(0) followed by a 4-byte record count (0). Each appended record
bumps the count by one and sets one flag bit in the batch's
+0x24 word: Put 0x2, Delete 0x4, SingleDelete 0x8, Merge 0x10,
DeleteRange 0x200, PutEntity 0x1000.

Status is the 16-byte layout pinned by PR #3202: code at +0x00
(u16), subcode at +0x02 (u32), message pointer at +0x08.
Codes used here: 0 OK, 3 NotSupported, 4 InvalidArgument.

Error paths pinned from the binary:
  * guard non-OK: the wrapper copies the guard Status into out
    (message deep-copied with the strdup helper 0x61cf610) and
    returns without calling the implementation.
  * Merge, merge operator missing: the wrapper returns
    NotSupported "Provide a merge_operator when opening DB".
  * middle, CF resolution code != 0: the resolution Status is
    propagated into out.
  * PutEntity, no column-family handle (rdx == 0):
    InvalidArgument "Cannot call this method without a column
    family handle".
  * PutEntity, CF timestamp size != 0:
    InvalidArgument "Cannot call this method on column family
    enabling timestamp".
  * CF resolution, default-CF timestamp size mismatch:
    InvalidArgument "Default cf timestamp size mismatch".
  * PutEntity, key too large / entity too large:
    InvalidArgument "key is too large" /
    "wide column entity is too large". Both thresholds are
    pinned at 0xFFFFFFFF: the inner compares the key Slice
    length (parts array +0x08) against 0xffffffff, and the
    entity size computed by 0x5fb4f60 against 0xffffffff.

Unknowns (recorded, not modelled): what the virtual slot 0xe0
dispatch does with the batch (the model records the dispatch
call: the DB object, the batch rep_ and the operation); the
full internals of the five tail callees (0x5fbed30, 0x5fbfc20,
0x5fc0910, 0x5fc1600, 0x5fc24f0) — their record-type bytes are
pinned (same as the inners) but their length-encoding, count
bump and hash epilogue are not resolved, so the model treats
the tail path as the same record shape with the plain key;
the exact entity-size computation behind 0x5fb4f60 (the model
uses key length + value length as its documented
approximation); the exact object identities behind the
wrapper/impl argument slots (arg0 = out Status*, arg1 = the
rsi-object, arg2 = the rdx-object, arg3/arg4/arg5 = op
arguments); the batch's post-append hash-combine epilogue.
"""
from types import MappingProxyType
from decimal import Decimal
from fractions import Fraction

# Operation table: name -> (vtable slot, type byte default CF,
# type byte with CF, flag bit in batch +0x24, inner appender).
# Slots are counted from the vtable pointer 0x64cd498 (slot 0
# = the destructor); they are the RELATIVE relocation offsets
# (reloc vaddr - 0x64cd498) / 8, verified by census.py.
OPS = MappingProxyType({
    "put": (2, 0x01, 0x05, 0x0002, 0x5FBF0B0),
    "putentity": (7, 0x16, 0x17, 0x1000, 0x5FC46C0),
    "delete": (13, 0x00, 0x04, 0x0004, 0x5FBFF40),
    "singledelete": (18, 0x07, 0x08, 0x0008, 0x5FC0C30),
    "deleterange": (23, 0x0F, 0x0E, 0x0200, 0x5FC1980),
    "merge": (8, 0x02, 0x06, 0x0010, 0x5FC3B00),
})

# WriteBatch vtable (rocksdb::WriteBatch), from the RELATIVE
# relocations at 0x64cd498..: slot -> function address.
VTABLE = MappingProxyType({
    2: 0x5FBF5D0, 7: 0x5FC4DB0, 8: 0x5FC4020, 13: 0x5FC0320,
    18: 0x5FC1010, 23: 0x5FC1E60,
})
VTABLE_ADDR = 0x64CD498
TYPEINFO_NAME = "rocksdb::WriteBatch"

OK = 0
NOT_SUPPORTED = 3
INVALID_ARGUMENT = 4

MERGE_OPERATOR_MSG = "Provide a merge_operator when opening DB"
NO_CF_HANDLE_MSG = "Cannot call this method without a column family handle"
CF_TIMESTAMP_MSG = "Cannot call this method on column family enabling timestamp"
TS_MISMATCH_MSG = "Default cf timestamp size mismatch"
KEY_TOO_LARGE_MSG = "key is too large"
ENTITY_TOO_LARGE_MSG = "wide column entity is too large"

# The guard message, pinned by PR #3202.
GUARD_MSG_PREFIX = "cannot call this method on column family "


MASK64 = (1 << 64) - 1


def _is_null_qword(value):
    # A bool/int-subclass or float/complex/Decimal/Fraction
    # spelling is not an opaque pointer token: False, 0.0 and
    # Decimal(0) hash/compare as the null qword yet read as a
    # live pointer (cf. sibling_driver_115._is_null_qword and
    # two_flag_lazy_init_115._is_null_ptr). Refuse them.
    if isinstance(value, (int, float, complex, Decimal, Fraction)) \
            and type(value) is not int:
        raise ValueError("pointer qword is not an exact integer: %r"
                         % (value,))
    return value is None or (type(value) is int and (value & MASK64) == 0)


def _exact(value, mask, label):
    if type(value) is not int:
        raise ValueError(label + " must be an integer")
    return value & mask


def _ts_size(value):
    if type(value) is not int or value < 0:
        raise ValueError("timestamp size must be a non-negative integer")
    return value & ((1 << 64) - 1)


def _field(obj, name):
    # Only an exact str key is the documented field: a
    # str-subclass key hash-equal to the field name was found by
    # attribute lookup, so the model read a key that is not the
    # documented field. A missing or respelled field keeps the
    # missing-field ValueError; fields on arms that never read
    # them, and unrelated extra keys, stay unread.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        raise ValueError("%s is missing field %r" % (type(obj).__name__, name)) from None
    if type(state) is not dict or not any(
            type(key) is str and key == name for key in state):
        raise ValueError("%s is missing field %r" % (type(obj).__name__, name))
    return state[name]


class Status:
    """A 16-byte rocksdb Status: code +0x00, subcode +0x02,
    message pointer +0x08."""

    def __init__(self, code=OK, subcode=0, message=None):
        if type(code) is not int or type(subcode) is not int:
            raise ValueError("status code/subcode must be exact integers")
        if _is_null_qword(message):
            message = None
        elif type(message) is not str:
            raise ValueError("status message must be an exact str or None")
        self.code = code
        self.subcode = subcode
        self.message = message

    @property
    def ok(self):
        # All six wrappers test Status::code_ as a single byte (cmpb $0x0
        # at 0x5e94581, 0x5e94b61, 0x5e94ddc, 0x5e952fc, 0x5e95841, 0x5e95daf)
        # while movzwl copies the 2-byte (code_, subcode_) word on non-OK.
        return _exact(_field(self, "code"), 0xFF, "status code") == OK

    def to_bytes(self, msg_ptr=0):
        """The 16-byte layout: code u16 at +0x00, subcode u32 at
        +0x02, two zero bytes at +0x06..+0x07, message pointer
        at +0x08. msg_ptr is caller-supplied: the model does not
        invent heap addresses."""
        import struct
        return struct.pack("<H", _exact(_field(self, "code"), 0xFFFF, "status code")) \
            + struct.pack("<I", _exact(_field(self, "subcode"), 0xFFFFFFFF,
                                       "status subcode")) \
            + b"\x00\x00" \
            + struct.pack("<Q", _exact(msg_ptr, (1 << 64) - 1,
                                       "message pointer"))

    def __repr__(self):
        return "Status(code=%d, subcode=%d, message=%r)" % (
            _field(self, "code"), _field(self, "subcode"),
            _field(self, "message"))


def put_varint32(value):
    """RocksDB PutVarint32: little-endian base-128."""
    value = _exact(value, 0xFFFFFFFF, "varint32 value")
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


class WriteBatch:
    """A rocksdb::WriteBatch as the binary builds it: rep_ starts
    as 12 NUL bytes (sequence 0, count 0); +0x24 is the flag word."""

    def __init__(self):
        self.rep = bytearray(12)
        self.flags = 0

    def _rep(self):
        rep = _field(self, "rep")
        if type(rep) is not bytearray or len(rep) < 12:
            raise ValueError("batch rep shape is not the modelled one")
        return rep

    @property
    def sequence(self):
        import struct
        return struct.unpack_from("<Q", self._rep(), 0)[0]

    @property
    def count(self):
        import struct
        return struct.unpack_from("<I", self._rep(), 8)[0]

    def _bump_count(self):
        import struct
        struct.pack_into("<I", self._rep(), 8,
                         (self.count + 1) & 0xFFFFFFFF)

    def append_record(self, op, cf_id, key, value=None, ts_size=0):
        """Append one record for op. value is required for put,
        merge and putentity; ignored for delete, singledelete
        and deleterange (which take a second key instead).
        ts_size is the column family's timestamp size: nonzero
        means the inner appender wrote the key with a
        zero-filled timestamp suffix of that length; zero means
        the tail callee wrote the record with the plain key.
        Returns (record bytes, path) where path is "inner" or
        "tail"."""
        # Exact WriteBatch only: a subclass overriding
        # _bump_count (or lying through rep/flags properties)
        # could append a record while leaving the count word
        # at its old value, breaking the rep_ invariant.
        if type(self) is not WriteBatch:
            raise ValueError("batch must be an exact WriteBatch")
        if type(op) is not str or op not in OPS:
            raise ValueError("unknown WriteBatch operation %r" % (op,))
        if type(_field(self, "rep")) is not bytearray or len(self.rep) < 12 \
                or type(_field(self, "flags")) is not int or self.flags < 0:
            raise ValueError("batch rep/flags shape is not the modelled one")
        if type(key) is not bytes:
            raise ValueError("record key must be exact bytes")
        _slot, type_default, type_cf, flag, _inner = OPS[op]
        # The record shape is fixed per op (module docstring):
        # put/merge/putentity carry a value and deleterange its
        # second key, so a missing one must refuse before the
        # batch is touched instead of appending a truncated
        # record; delete/singledelete ignore the value slot.
        if op in ("put", "merge", "putentity", "deleterange"):
            if value is None:
                raise ValueError("%s record requires a value" % op)
            if type(value) is not bytes:
                raise ValueError("%s record value must be exact bytes" % op)
        else:
            value = None
        cf_id = _exact(cf_id, 0xFFFFFFFF, "column-family id")
        ts_size = _ts_size(ts_size)
        if op == "putentity" and ts_size != 0:
            # PutEntity never takes a timestamp: its middle returns
            # InvalidArgument and its inner is the plain-key path, so
            # a direct append must not suffix the key either.
            raise ValueError("putentity record takes no timestamp suffix")
        if op == "putentity" or ts_size > 0:
            path = "inner"
        else:
            path = "tail"
        record_key = key + b"\x00" * ts_size
        record = bytearray()
        record.append(type_cf if cf_id != 0 else type_default)
        if cf_id != 0:
            record += put_varint32(cf_id)
        record += put_varint32(len(record_key))
        record += record_key
        if value is not None:
            record_value = (value + b"\x00" * ts_size
                            if op == "deleterange" else value)
            record += put_varint32(len(record_value))
            record += record_value
        self.rep += record
        self._bump_count()
        self.flags |= flag
        return bytes(record), path


def check_putentity_sizes(key_len, entity_len):
    """The PutEntity inner's size checks, pinned from the
    binary: key length > 0xFFFFFFFF -> "key is too large";
    entity size > 0xFFFFFFFF -> "wide column entity is too
    large". The binary computes the entity size via 0x5fb4f60
    (not resolved here); the caller supplies it, modelled as
    key length + value length. Returns a Status, or None when
    both sizes are within bounds."""
    if _exact(key_len, (1 << 64) - 1, "key length") > 0xFFFFFFFF:
        return Status(INVALID_ARGUMENT, message=KEY_TOO_LARGE_MSG)
    if _exact(entity_len, (1 << 64) - 1, "entity size") > 0xFFFFFFFF:
        return Status(INVALID_ARGUMENT, message=ENTITY_TOO_LARGE_MSG)
    return None


class CfResolve:
    """The column-family resolution record 0x5fbbc90 fills:
    timestamp size at +0x00, CF id (dword) at +0x08, Status
    code at +0x10, subcode bytes at +0x11..+0x15, message at
    +0x18."""

    def __init__(self, ts_size=0, cf_id=0, code=OK, message=None):
        if type(ts_size) is not int or type(cf_id) is not int \
                or type(code) is not int:
            raise ValueError("resolve fields must be exact integers")
        if _is_null_qword(message):
            message = None
        elif type(message) is not str:
            raise ValueError("resolve message must be an exact str or None")
        self.ts_size = ts_size
        self.cf_id = cf_id
        self.code = code
        self.message = message

    @property
    def ok(self):
        return _exact(_field(self, "code"), 0xFF, "resolve code") == OK


def run_operation(op, guard_status, resolve, key, value=None,
                  merge_operator_present=True, dispatch=None):
    """Run one wrapper->impl->middle->dispatch pipeline.

    guard_status: the Status the timestamp guard returned.
    resolve: the CfResolve record for the column family; its
      ts_size decides the append path (0 -> tail callee,
      nonzero -> inner appender with a zero timestamp suffix;
      PutEntity errors instead when nonzero).
    dispatch: optional callable(db_object, batch, op) standing in
      for the virtual slot 0xe0 call; it must return a Status.
    Returns (Status, WriteBatch or None, dispatch record or None,
    path or None) where path is "inner" or "tail".
    """
    if type(guard_status) is not Status:
        raise ValueError("guard status must be an exact Status")
    if not _is_null_qword(resolve) and type(resolve) is not CfResolve:
        raise ValueError("resolve must be an exact CfResolve or None")
    if type(merge_operator_present) is not bool:
        raise ValueError("merge_operator_present must be an exact bool")
    if dispatch is not None and not callable(dispatch):
        raise ValueError("dispatch must be callable or None")
    out = Status()
    if not guard_status.ok:
        # Wrapper: copy the guard Status; non-null message goes through
        # 0x61cf610 (strdup: strlen@plt + __strncpy_chk), truncating at
        # the first NUL byte.
        out.code = _exact(_field(guard_status, "code"), 0xFFFF,
                          "status code")
        out.subcode = _exact(_field(guard_status, "subcode"),
                             0xFFFFFFFF, "status subcode")
        msg = _field(guard_status, "message")
        if _is_null_qword(msg):
            out.message = None
        elif type(msg) is not str:
            raise ValueError("status message must be an exact str or None")
        else:
            out.message = msg.split("\x00", 1)[0]
        return out, None, None, None
    if type(op) is not str or op not in OPS:
        raise ValueError("unknown WriteBatch operation %r" % (op,))
    if op == "merge" and not merge_operator_present:
        # Merge wrapper's second gate (slot 0x30 + +0x5c8 null).
        out.code = NOT_SUPPORTED
        out.message = MERGE_OPERATOR_MSG
        return out, None, None, None
    if op == "putentity" and _is_null_qword(resolve):
        out.code = INVALID_ARGUMENT
        out.message = NO_CF_HANDLE_MSG
        return out, None, None, None
    if _is_null_qword(resolve):
        raise ValueError("resolve must be an exact CfResolve for %s" % op)
    if not resolve.ok:
        # All six middles test cmpb $0x0 (+0x10) for OK, but copy the full
        # 16-bit (code_, subcode_) word via movzwl -> mov %r8w/%r9w,(%rbx)
        # (e.g. mid_put 0x5fbf61a/0x5fbf753, mid_putentity 0x5fc4df9/0x5fc4eae).
        out.code = _exact(_field(resolve, "code"), 0xFFFF,
                          "resolve code")
        msg = _field(resolve, "message")
        if _is_null_qword(msg):
            out.message = None
        elif type(msg) is not str:
            raise ValueError("resolve message must be an exact str or None")
        else:
            out.message = msg
        return out, None, None, None
    # ts_size/cf_id are read by the append below; require them
    # before a batch exists. message stays unread on this arm.
    _field(resolve, "ts_size")
    _field(resolve, "cf_id")
    if op == "putentity" and _exact(resolve.ts_size, (1 << 64) - 1,
                                    "timestamp size") != 0:
        out.code = INVALID_ARGUMENT
        out.message = CF_TIMESTAMP_MSG
        return out, None, None, None
    batch = WriteBatch()
    if op == "putentity":
        if type(key) is not bytes:
            raise ValueError("record key must be exact bytes")
        if value is None:
            raise ValueError("%s record requires a value" % op)
        if type(value) is not bytes:
            raise ValueError("%s record value must be exact bytes" % op)
        size_error = check_putentity_sizes(
            len(key), len(key) + len(value))
        if size_error is not None:
            return size_error, batch, None, None
    _record, path = batch.append_record(
        op, resolve.cf_id, key, value, ts_size=resolve.ts_size)
    record = None
    if dispatch is not None:
        record = dispatch("db-object", batch, op)
        # All six impls pass their sret out as %rdi to virtual slot 0xe0
        # (%rbx in put 0x5e9447a, %rbp in putentity 0x5e94a03), so the
        # callee's Status is the returned one.
        if type(record) is Status:
            out = record
    return out, batch, record, path
