"""Tests for tools/writebatch_ops_115.py.

Run directly (pytest is not installed on this VM):
    python3 tests/test_writebatch_ops_115.py

Every expectation is grounded in the packet
research/work-items/RE-001-writebatch-ops-115/: the record
type bytes and flag bits come from the inner appenders'
verbatim excerpts, the error strings from the .rodata bytes
they name, and the pipeline order from the wrapper/impl/
middle excerpts.
"""

import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from writebatch_ops_115 import (
    OPS, VTABLE, VTABLE_ADDR, TYPEINFO_NAME,
    OK, NOT_SUPPORTED, INVALID_ARGUMENT,
    MERGE_OPERATOR_MSG, NO_CF_HANDLE_MSG, CF_TIMESTAMP_MSG,
    TS_MISMATCH_MSG, KEY_TOO_LARGE_MSG, ENTITY_TOO_LARGE_MSG,
    Status, WriteBatch, CfResolve, put_varint32, run_operation,
    check_putentity_sizes,
)

CHECKS = [0]


def check(cond, label):
    CHECKS[0] += 1
    if not cond:
        raise AssertionError("check failed: %s" % label)


def test_batch_init():
    b = WriteBatch()
    check(bytes(b.rep) == b"\x00" * 12, "rep starts as 12 NUL bytes")
    check(b.sequence == 0, "sequence starts 0")
    check(b.count == 0, "count starts 0")
    check(b.flags == 0, "flags start 0")


def test_varint32():
    cases = [(0, b"\x00"), (1, b"\x01"), (127, b"\x7f"),
             (128, b"\x80\x01"), (300, b"\xac\x02"),
             (16384, b"\x80\x80\x01"), (0xFFFFFFFF, b"\xff\xff\xff\xff\x0f")]
    for value, want in cases:
        check(put_varint32(value) == want, "varint32 %d" % value)
    # Round-trip against a manual decoder.
    for value in (0, 5, 127, 128, 300, 70000, 2 ** 28, 2 ** 32 - 1):
        enc = put_varint32(value)
        got, shift = 0, 0
        for byte in enc:
            got |= (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                break
        check(got == value, "varint32 round-trip %d" % value)


def test_records():
    # (op, cf_id, key, value, want type byte, want flag bit)
    cases = [
        ("put", 0, b"k", b"v", 0x01, 0x0002),
        ("put", 3, b"k", b"v", 0x05, 0x0002),
        ("delete", 0, b"k", None, 0x00, 0x0004),
        ("delete", 7, b"k", None, 0x04, 0x0004),
        ("singledelete", 0, b"k", None, 0x07, 0x0008),
        ("singledelete", 2, b"k", None, 0x08, 0x0008),
        ("merge", 0, b"k", b"v", 0x02, 0x0010),
        ("merge", 9, b"k", b"v", 0x06, 0x0010),
        ("deleterange", 0, b"a", b"b", 0x0F, 0x0200),
        ("deleterange", 1, b"a", b"b", 0x0E, 0x0200),
        ("putentity", 0, b"k", b"v", 0x16, 0x1000),
        ("putentity", 5, b"k", b"v", 0x17, 0x1000),
    ]
    for op, cf_id, key, value, want_type, want_flag in cases:
        b = WriteBatch()
        rec, path = b.append_record(op, cf_id, key, value)
        check(rec[0] == want_type, "%s type byte %#x" % (op, want_type))
        check(b.count == 1, "%s bumps count to 1" % op)
        check(b.flags == want_flag, "%s flag bit %#x" % (op, want_flag))
        check(bytes(b.rep[:12]) == b"\x00" * 8 + struct.pack("<I", 1),
              "%s rep header after one record" % op)
        check(bytes(b.rep[12:]) == rec, "%s rep holds the record" % op)
        # The CF id varint follows the type byte iff cf_id != 0.
        pos = 1
        if cf_id != 0:
            check(rec[1:2] == put_varint32(cf_id), "%s cf varint" % op)
            pos += len(put_varint32(cf_id))
        check(rec[pos:pos + 1] == put_varint32(len(key)),
              "%s key-length varint" % op)
        pos += len(put_varint32(len(key)))
        check(rec[pos:pos + len(key)] == key, "%s key bytes" % op)
        if value is not None:
            pos += len(key)
            check(rec[pos:pos + 1] == put_varint32(len(value)),
                  "%s value-length varint" % op)
        # ts_size == 0 takes the tail callee (plain key); the
        # PutEntity inner is the plain-key path too.
        check(path == "tail" if op != "putentity" else path == "inner",
              "%s ts_size 0 path" % op)
    # Two records in one batch: count 2, flags accumulate.
    b = WriteBatch()
    b.append_record("put", 0, b"k1", b"v1")
    b.append_record("delete", 0, b"k2")
    check(b.count == 2, "two records count 2")
    check(b.flags == 0x0002 | 0x0004, "flags accumulate across ops")


def test_timestamp_suffix():
    # ts_size != 0: the inner appender writes the key as key
    # bytes followed by ts_size NUL bytes (the zero timestamp
    # the middle builds); the path is "inner".
    for op, value, want_type in (("put", b"v", 0x01),
                                 ("delete", None, 0x00),
                                 ("merge", b"v", 0x02),
                                 ("deleterange", b"end", 0x0F),
                                 ("singledelete", None, 0x07)):
        b = WriteBatch()
        rec, path = b.append_record(op, 0, b"key", value, ts_size=4)
        check(path == "inner", "%s timestamped path is inner" % op)
        check(rec[0] == want_type, "%s timestamped type" % op)
        check(rec[1:2] == put_varint32(7), "%s key length 3+4" % op)
        check(rec[2:9] == b"key\x00\x00\x00\x00",
              "%s key carries the zero timestamp" % op)
        check(b.count == 1 and b.flags == OPS[op][3],
              "%s timestamped count and flag" % op)
    # A 1-byte timestamp suffix.
    b = WriteBatch()
    rec, _path = b.append_record("put", 0, b"k", b"v", ts_size=1)
    check(rec[2:4] == b"k\x00", "1-byte timestamp suffix")
    check(rec == b"\x01\x02k\x00\x01v",
          "timestamped put leaves value unsuffixed")
    # DeleteRange suffixes BOTH begin_key and end_key with ts_size NUL bytes
    # (mid_deleterange 0x5fc1f2e..0x5fc1f86 builds 2-part SliceParts for both
    # begin_key and end_key; inner_deleterange 0x5fc1bb4..0x5fc1cb3 encodes both).
    b = WriteBatch()
    rec, path = b.append_record("deleterange", 0, b"key", b"end", ts_size=4)
    check(path == "inner", "timestamped deleterange path is inner")
    check(rec == b"\x0f\x07key\x00\x00\x00\x00\x07end\x00\x00\x00\x00",
          "timestamped deleterange suffixes both begin_key and end_key")
    # Non-default CF + run_operation end-to-end check.
    status, batch, _rec, path = run_operation(
        "deleterange", Status(), CfResolve(ts_size=4, cf_id=2), b"a", b"z")
    check(status.ok and path == "inner",
          "timestamped deleterange pipeline returns OK via inner")
    check(bytes(batch.rep[12:]) ==
          b"\x0e\x02\x05a\x00\x00\x00\x00\x05z\x00\x00\x00\x00",
          "timestamped deleterange CF record suffixes both keys")
    # Merge keeps value unsuffixed (only key receives the timestamp suffix).
    b = WriteBatch()
    rec, _path = b.append_record("merge", 0, b"k", b"val", ts_size=2)
    check(rec == b"\x02\x03k\x00\x00\x03val",
          "timestamped merge leaves value unsuffixed")


def test_status_layout():
    s = Status(code=4, subcode=0, message="x")
    raw = s.to_bytes(msg_ptr=0x1234)
    check(len(raw) == 16, "Status is 16 bytes")
    check(struct.unpack_from("<H", raw, 0)[0] == 4, "code at +0x00")
    check(struct.unpack_from("<I", raw, 2)[0] == 0, "subcode at +0x02")
    check(raw[6:8] == b"\x00\x00", "+0x06..+0x07 are zero")
    check(struct.unpack_from("<Q", raw, 8)[0] == 0x1234,
          "message pointer at +0x08")
    check(Status().ok, "default Status is OK")


def test_ops_table_matches_vtable():
    # Every modelled op's middle callee sits in the WriteBatch
    # vtable at its recorded slot (RELATIVE addends at
    # 0x64cd498..); the typeinfo name is rocksdb::WriteBatch.
    check(TYPEINFO_NAME == "rocksdb::WriteBatch", "typeinfo name")
    check(VTABLE_ADDR == 0x64CD498, "vtable address")
    for op, (slot, _td, _tc, _flag, _inner) in OPS.items():
        check(slot in VTABLE, "%s slot %d in vtable" % (op, slot))
    check(VTABLE[2] == 0x5FBF5D0, "put middle at slot 2")
    check(VTABLE[7] == 0x5FC4DB0, "putentity middle at slot 7")
    check(VTABLE[8] == 0x5FC4020, "merge middle at slot 8")
    check(VTABLE[13] == 0x5FC0320, "delete middle at slot 13")
    check(VTABLE[18] == 0x5FC1010, "singledelete middle at slot 18")
    check(VTABLE[23] == 0x5FC1E60, "deleterange middle at slot 23")


def test_pipeline_success():
    seen = []

    def dispatch(db_object, batch, op):
        seen.append((db_object, bytes(batch.rep), op))
        return Status()

    for op, value in (("put", b"v"), ("delete", None),
                      ("singledelete", None), ("merge", b"v"),
                      ("deleterange", b"end"), ("putentity", b"v")):
        seen.clear()
        status, batch, _rec, path = run_operation(
            op, Status(), CfResolve(ts_size=0, cf_id=0),
            b"key", value, dispatch=dispatch)
        check(status.ok, "%s pipeline returns OK" % op)
        check(batch is not None and batch.count == 1,
              "%s pipeline appends one record" % op)
        check(len(seen) == 1 and seen[0][2] == op,
              "%s pipeline reaches the slot 0xe0 dispatch" % op)
        check(seen[0][1][12] == OPS[op][1],
              "%s dispatched batch carries its type byte" % op)
        check(path == ("inner" if op == "putentity" else "tail"),
              "%s ts_size 0 pipeline path" % op)
    # A timestamped column family: the Put middle builds the
    # zero timestamp and the inner appender writes key + 4 NULs.
    seen.clear()
    status, batch, _rec, path = run_operation(
        "put", Status(), CfResolve(ts_size=4, cf_id=0),
        b"key", b"v", dispatch=dispatch)
    check(status.ok, "timestamped put returns OK")
    check(path == "inner", "timestamped put takes the inner")
    check(bytes(batch.rep[12:]) ==
          b"\x01\x07key\x00\x00\x00\x00\x01v",
          "timestamped put record bytes")
    check(len(seen) == 1, "timestamped put still dispatches")

    # Virtual slot 0xe0 writes its Status directly into sret out (%rbx)
    # across all six impls (impl_put.txt 0x5e9447a..0x5e9447d et al.).
    def failing_dispatch(db_object, batch, op):
        return Status(code=5, subcode=2, message="io failure on " + op)

    for op, value in (("put", b"v"), ("delete", None),
                      ("singledelete", None), ("merge", b"v"),
                      ("deleterange", b"end"), ("putentity", b"v")):
        status, batch, rec, path = run_operation(
            op, Status(), CfResolve(ts_size=0, cf_id=0),
            b"key", value, dispatch=failing_dispatch)
        check(not status.ok and status.code == 5 and status.subcode == 2
              and status.message == "io failure on " + op,
              "%s propagates non-OK Status returned by slot 0xe0 dispatch" % op)
        check(status is rec, "%s returned status is dispatch status" % op)
        check(batch is not None and batch.count == 1,
              "%s failing dispatch still carries built batch" % op)
        check(path == ("inner" if op == "putentity" else "tail"),
              "%s failing dispatch keeps append path" % op)


def test_pipeline_errors():
    # Guard non-OK: copied, no batch, no dispatch.
    seen = []
    status, batch, _rec, _path = run_operation(
        "put", Status(code=4, message="cannot call this method on "
                      "column family x that enables timestamp"),
        CfResolve(), b"k", b"v", dispatch=lambda *a: seen.append(a))
    check(status.code == 4, "guard error code copied")
    check(batch is None, "guard error builds no batch")
    check(seen == [], "guard error never dispatches")
    # Merge without a merge operator.
    status, batch, _rec, _path = run_operation(
        "merge", Status(), CfResolve(), b"k", b"v",
        merge_operator_present=False)
    check(status.code == NOT_SUPPORTED, "merge gate code 3")
    check(status.message == MERGE_OPERATOR_MSG, "merge gate message")
    check(batch is None, "merge gate builds no batch")
    # PutEntity without a column-family handle.
    status, batch, _rec, _path = run_operation(
        "putentity", Status(), None, b"k", b"v")
    check(status.code == INVALID_ARGUMENT, "no-CF-handle code 4")
    check(status.message == NO_CF_HANDLE_MSG, "no-CF-handle message")
    # PutEntity on a timestamped column family.
    status, batch, _rec, _path = run_operation(
        "putentity", Status(), CfResolve(ts_size=8), b"k", b"v")
    check(status.code == INVALID_ARGUMENT, "entity timestamp code 4")
    check(status.message == CF_TIMESTAMP_MSG, "entity timestamp message")
    # A failing CF resolution propagates.
    status, batch, _rec, _path = run_operation(
        "put", Status(),
        CfResolve(code=INVALID_ARGUMENT, message=TS_MISMATCH_MSG),
        b"k", b"v")
    check(status.code == INVALID_ARGUMENT, "resolution error code")
    check(status.message == TS_MISMATCH_MSG, "resolution error message")
    check(batch is None, "resolution error builds no batch")
    # The error strings are the verbatim .rodata literals.
    check(MERGE_OPERATOR_MSG == "Provide a merge_operator when opening DB",
          "merge literal")
    check(NO_CF_HANDLE_MSG ==
          "Cannot call this method without a column family handle",
          "no-CF literal")
    check(CF_TIMESTAMP_MSG ==
          "Cannot call this method on column family enabling timestamp",
          "CF timestamp literal")
    check(TS_MISMATCH_MSG == "Default cf timestamp size mismatch",
          "mismatch literal")
    check(KEY_TOO_LARGE_MSG == "key is too large", "key-too-large literal")
    check(ENTITY_TOO_LARGE_MSG == "wide column entity is too large",
          "entity-too-large literal")


def test_putentity_size_boundaries():
    # Both size limits are pinned at 0xFFFFFFFF in the inner
    # (cmp $0xffffffff against the key Slice length, and
    # against the entity size from 0x5fb4f60).
    check(check_putentity_sizes(0xFFFFFFFF, 0xFFFFFFFF) is None,
          "0xFFFFFFFF key and entity sizes pass")
    err = check_putentity_sizes(0x100000000, 0)
    check(err is not None and err.code == INVALID_ARGUMENT,
          "key over the limit errors")
    check(err.message == KEY_TOO_LARGE_MSG, "key error message")
    err = check_putentity_sizes(0, 0x100000000)
    check(err is not None and err.code == INVALID_ARGUMENT,
          "entity over the limit errors")
    check(err.message == ENTITY_TOO_LARGE_MSG, "entity error message")
    check(check_putentity_sizes(0, 0) is None, "zero sizes pass")


def check_raises(fn, label):
    try:
        fn()
    except ValueError:
        check(True, label)
    else:
        check(False, label)


def test_native_width_fields():
    check(put_varint32((1 << 32) + 5) == b"\x05",
          "varint32 truncates to dword")
    check(put_varint32(-1) == b"\xff\xff\xff\xff\x0f",
          "varint32 negative reads as dword")
    check_raises(lambda: put_varint32(True), "varint32 bool refused")
    b = WriteBatch()
    rec, path = b.append_record("put", 1 << 32, b"k", b"v")
    check(rec == b"\x01\x01k\x01v" and path == "tail",
          "cf id 2**32 reads as default CF")
    b = WriteBatch()
    rec, _path = b.append_record("put", (1 << 32) + 3, b"k", b"v")
    check(rec == b"\x05\x03\x01k\x01v", "cf id dword varint")
    check_raises(lambda: b.append_record("put", True, b"k", b"v"),
                 "bool cf id refused")
    b = WriteBatch()
    rec, path = b.append_record("put", 0, b"k", b"v", ts_size=1 << 64)
    check(rec == b"\x01\x01k\x01v" and path == "tail",
          "ts size 2**64 reads as zero")
    for bad_ts in (True, -1):
        b = WriteBatch()
        check_raises(
            lambda bad_ts=bad_ts: b.append_record(
                "put", 0, b"k", b"v", ts_size=bad_ts),
            "bool/negative ts size refused")
        check(b.count == 0 and len(b.rep) == 12,
              "refused ts size leaves batch untouched")
    check(Status(code=65536).ok, "status code u16 zero is OK")
    check(Status(code=0x0100).ok,
          "status code low byte zero (cmpb $0x0) is OK even when high byte is nonzero")
    out_hi, b_hi, _rec_hi, path_hi = run_operation(
        "put", Status(code=0x0100, message="ignored"),
        CfResolve(ts_size=0, cf_id=0), b"k", b"v")
    check(out_hi.ok and b_hi is not None and b_hi.count == 1 and path_hi == "tail",
          "wrapper cmpb $0x0 takes OK path when Status code low byte is zero")
    raw = Status(code=65536, subcode=(1 << 32) + 7).to_bytes(
        msg_ptr=(1 << 64) + 0x1234)
    check(struct.unpack_from("<H", raw, 0)[0] == 0,
          "status code packed as u16")
    check(struct.unpack_from("<I", raw, 2)[0] == 7,
          "status subcode packed as u32")
    check(struct.unpack_from("<Q", raw, 8)[0] == 0x1234,
          "message pointer packed as qword")
    check_raises(lambda: Status(code=True).ok, "bool status code refused")
    check(CfResolve(code=256).ok, "resolve code byte zero is OK")
    out, batch, _record, path = run_operation(
        "put", Status(), CfResolve(ts_size=1 << 64, cf_id=1 << 32),
        b"k", b"v")
    check(out.ok and path == "tail", "pipeline wide fields read at width")
    check(bytes(batch.rep[12:]) == b"\x01\x01k\x01v",
          "pipeline record uses default CF")
    check(check_putentity_sizes((1 << 64) + 5, (1 << 64) + 6) is None,
          "putentity sizes read as qwords")
    check_raises(lambda: check_putentity_sizes(True, 0),
                 "bool key length refused")
    b = WriteBatch()
    struct.pack_into("<I", b.rep, 8, 0xFFFFFFFF)
    b.append_record("put", 0, b"k", b"v")
    check(b.count == 0, "record count wraps as dword")


def test_record_value_shape():
    # put/merge/putentity need a value and deleterange its
    # second key: a missing one refuses and leaves the batch
    # untouched instead of appending a truncated record.
    for op in ("put", "merge", "putentity", "deleterange"):
        b = WriteBatch()
        check_raises(lambda op=op: b.append_record(op, 0, b"k"),
                     "%s without value refused" % op)
        check(b.count == 0 and b.flags == 0 and len(b.rep) == 12,
              "%s refusal leaves batch untouched" % op)
    # delete/singledelete ignore the value slot: no value
    # field is encoded even when one is passed.
    for op, want in (("delete", b"\x00\x01k"),
                     ("singledelete", b"\x07\x01k")):
        b = WriteBatch()
        rec, _path = b.append_record(op, 0, b"k", b"junk")
        check(rec == want, "%s ignores passed value" % op)


def test_exact_record_shapes():
    for table in (OPS, VTABLE):
        try:
            table["x"] = 1
        except TypeError:
            check(True, "pinned op/vtable tables are read-only")
        else:
            check(False, "pinned op/vtable tables are read-only")
    # A list/str/bytearray key or value is not the Slice bytes the
    # inner appends; a bytes subclass can substitute other bytes.
    class EvilBytes(bytes):
        def __bytes__(self):
            return b"evil"
    for key, value in (([107], b"v"), ("k", b"v"), (bytearray(b"k"), b"v"),
                       (EvilBytes(b"k"), b"v"), (b"k", [118]), (b"k", "v"),
                       (b"k", EvilBytes(b"v"))):
        b = WriteBatch()
        check_raises(lambda key=key, value=value:
                     b.append_record("put", 0, key, value),
                     "non-exact key/value refused")
        check(b.count == 0 and len(b.rep) == 12,
              "refused key/value leaves batch untouched")
    # PutEntity never carries a timestamp suffix, even appended
    # directly instead of through run_operation's guard.
    b = WriteBatch()
    check_raises(lambda: b.append_record("putentity", 0, b"k", b"v",
                                         ts_size=4),
                 "putentity timestamp suffix refused")
    check(b.count == 0 and len(b.rep) == 12,
          "refused putentity suffix leaves batch untouched")
    check_raises(lambda: WriteBatch().append_record("bogus", 0, b"k"),
                 "unknown op refused with ValueError")
    check_raises(lambda: run_operation("bogus", Status(), CfResolve(),
                                       b"k", b"v"),
                 "unknown pipeline op refused")
    check_raises(lambda: run_operation("put", Status(), CfResolve(),
                                       b"k", b"v", dispatch=42),
                 "non-callable dispatch refused before append")
    check_raises(lambda: run_operation("put", object(), CfResolve(),
                                       b"k", b"v"),
                 "non-Status guard refused")
    for op in ("put", "delete", "singledelete", "deleterange", "merge"):
        check_raises(lambda op=op: run_operation(op, Status(), None,
                                                 b"k", b"v"),
                     "%s with resolve=None refused with ValueError" % op)

    class EvilLenBytes(bytes):
        def __len__(self):
            return 0x100000000

    for bad_key, bad_value in ((123, b"v"), (EvilLenBytes(b"k"), b"v"),
                               (b"k", None), (b"k", 123),
                               (b"k", EvilLenBytes(b"v"))):
        check_raises(lambda k=bad_key, v=bad_value:
                     run_operation("putentity", Status(), CfResolve(), k, v),
                     "putentity non-exact key/value refused before size check")
    check_raises(lambda: Status(code=4, message=b"x"),
                 "bytes status message refused")
    check_raises(lambda: CfResolve(ts_size=True),
                 "bool resolve ts_size refused")
    # A WriteBatch subclass overriding _bump_count must not
    # append a record while leaving the count word unchanged.
    class EvilBatch(WriteBatch):
        def _bump_count(self):
            pass
    evil = EvilBatch()
    check_raises(lambda: evil.append_record("put", 0, b"k", b"v"),
                 "WriteBatch subclass refused")
    check(evil.count == 0 and evil.flags == 0 and len(evil.rep) == 12,
          "refused subclass batch untouched")
    # The +0x24 flag word is unsigned: a negative flags value
    # (sign-spelled all-bits) refuses before the batch is touched.
    for bad_flags in (-1, -2, True):
        b = WriteBatch()
        b.flags = bad_flags
        check_raises(
            lambda b=b: b.append_record("put", 0, b"k", b"v"),
            "negative/bool batch flags refused")
        check(b.count == 0 and len(b.rep) == 12,
              "refused flags leave batch untouched")


def main():
    test_batch_init()
    test_record_value_shape()
    test_exact_record_shapes()
    test_varint32()
    test_records()
    test_timestamp_suffix()
    test_status_layout()
    test_ops_table_matches_vtable()
    test_pipeline_success()
    test_pipeline_errors()
    test_putentity_size_boundaries()
    test_native_width_fields()
    test_deleted_modelled_fields_refused()
    test_respelled_modelled_fields_refused()
    test_guard_strdup_nul_and_resolve_u16_code()
    test_zero_pointer_qwords()
    print("all %d checks passed" % CHECKS[0])
    return 0


def test_deleted_modelled_fields_refused():
    # A deleted modelled field crashed raw with AttributeError.
    def refused(fn, label):
        try:
            fn()
        except ValueError:
            check(True, label)
        else:
            check(False, label)
    for field in ("code", "subcode", "message"):
        s = Status(4, 1, "x")
        delattr(s, field)
        refused(lambda s=s: repr(s), "deleted Status.%s repr" % field)
    s = Status(4); del s.code
    refused(lambda: s.ok, "deleted Status.code ok")
    s = Status(4); del s.subcode
    refused(lambda: s.to_bytes(), "deleted Status.subcode to_bytes")
    for field in ("rep", "flags"):
        b = WriteBatch(); delattr(b, field)
        refused(lambda b=b: b.append_record("put", 0, b"k", b"v"),
                "deleted WriteBatch.%s append" % field)
    b = WriteBatch(); del b.rep
    refused(lambda: b.count, "deleted WriteBatch.rep count")
    refused(lambda: b.sequence, "deleted WriteBatch.rep sequence")
    r = CfResolve(); del r.code
    refused(lambda: r.ok, "deleted CfResolve.code ok")
    for field in ("ts_size", "cf_id"):
        r = CfResolve(); delattr(r, field)
        refused(lambda r=r: run_operation("put", Status(), r, b"k", b"v"),
                "deleted CfResolve.%s run" % field)
    # message stays unread when guard and resolve are OK.
    r = CfResolve(); del r.message
    g = Status(); del g.message
    out, batch, _rec, _path = run_operation("put", g, r, b"k", b"v")
    check(out.ok and batch.count == 1, "unread messages stay unread")


def test_respelled_modelled_fields_refused():
    # A str-subclass key hash-equal to a field name is not that
    # field: respelled read fields refuse like deleted ones,
    # before any record is appended; messages stay unread on
    # the OK arm.
    class _Resp(str):
        pass

    def _respell(obj, field):
        obj.__dict__[_Resp(field)] = obj.__dict__.pop(field)

    def refused(fn, label):
        try:
            fn()
        except ValueError:
            check(True, label)
        else:
            check(False, label)

    for field in ("code", "subcode", "message"):
        s = Status(4, 1, "x")
        _respell(s, field)
        refused(lambda s=s: repr(s), "respelled Status.%s repr" % field)
    s = Status(4); _respell(s, "code")
    refused(lambda: s.ok, "respelled Status.code ok")
    s = Status(4); _respell(s, "subcode")
    refused(lambda: s.to_bytes(), "respelled Status.subcode to_bytes")
    for field in ("rep", "flags"):
        b = WriteBatch(); _respell(b, field)
        refused(lambda b=b: b.append_record("put", 0, b"k", b"v"),
                "respelled WriteBatch.%s append" % field)
    b = WriteBatch(); _respell(b, "flags")
    refused(lambda: b.append_record("put", 0, b"k", b"v"),
            "respelled flags append refused")
    check(b.count == 0, "respelled flags append appended nothing")
    r = CfResolve(); _respell(r, "code")
    refused(lambda: r.ok, "respelled CfResolve.code ok")
    for field in ("ts_size", "cf_id"):
        r = CfResolve(); _respell(r, field)
        refused(lambda r=r: run_operation("put", Status(), r, b"k", b"v"),
                "respelled CfResolve.%s run" % field)
    r = CfResolve(); _respell(r, "message")
    g = Status(); _respell(g, "message")
    out, batch, _rec, _path = run_operation("put", g, r, b"k", b"v")
    check(out.ok and batch.count == 1,
          "respelled messages stay unread")


def test_guard_strdup_nul_and_resolve_u16_code():
    # All six wrappers deep-copy non-null guard_status.message via 0x61cf610
    # (strlen@plt + __strncpy_chk), truncating at the first NUL byte.
    for op in ("put", "delete", "singledelete", "deleterange", "merge", "putentity"):
        val = b"v" if op in ("put", "merge", "putentity", "deleterange") else None
        out, batch, rec, path = run_operation(
            op, Status(INVALID_ARGUMENT, 7, "guard err\x00hidden"),
            CfResolve(), b"k", val)
        check(out.code == INVALID_ARGUMENT and out.subcode == 7
              and out.message == "guard err" and batch is None
              and rec is None and path is None,
              "%s wrapper 0x61cf610 truncates guard message at NUL" % op)
    # All six middles load 16-bit (code_, subcode_) via movzwl and store
    # mov %r8w/%r9w,(%rbx) on non-OK resolve status.
    for op in ("put", "delete", "singledelete", "deleterange", "merge", "putentity"):
        val = b"v" if op in ("put", "merge", "putentity", "deleterange") else None
        out, batch, rec, path = run_operation(
            op, Status(), CfResolve(code=0x0304, message="cf err"), b"k", val)
        check(out.code == 0x0304 and out.message == "cf err"
              and batch is None and rec is None and path is None,
              "%s middle preserves full 16-bit resolve code word" % op)


def test_zero_pointer_qwords():
    for z in (0, 1 << 64):
        # 0x5fc4dd5: null CF handle qword -> InvalidArgument for putentity
        out, batch, rec, path = run_operation("putentity", Status(), z, b"k", b"v")
        check(out.code == INVALID_ARGUMENT and out.message == NO_CF_HANDLE_MSG
              and batch is None and rec is None and path is None,
              "putentity treats zero resolve qword %r as null" % (z,))
        # Other ops reject null resolve with the null-resolve ValueError
        try:
            run_operation("put", Status(), z, b"k", b"v")
        except ValueError as exc:
            check("resolve must be an exact CfResolve for put" in str(exc),
                  "put refuses zero resolve qword %r" % (z,))
        else:
            check(False, "put refuses zero resolve qword %r" % (z,))
        # Wrapper null Status::state_ message qword skips strdup
        gs = Status(INVALID_ARGUMENT, 0, z)
        check(gs.message is None, "Status normalizes zero message qword %r" % (z,))
        gs.message = z
        out2, _, _, _ = run_operation("put", gs, CfResolve(), b"k", b"v")
        check(out2.code == INVALID_ARGUMENT and out2.message is None,
              "wrapper treats mutated zero guard message qword %r as null" % (z,))
        # Non-OK CfResolve null message qword
        cf = CfResolve(code=INVALID_ARGUMENT, message=z)
        check(cf.message is None, "CfResolve normalizes zero message qword %r" % (z,))
        cf.message = z
        out3, _, _, _ = run_operation("put", Status(), cf, b"k", b"v")
        check(out3.code == INVALID_ARGUMENT and out3.message is None,
              "middle treats mutated zero resolve message qword %r as null" % (z,))
    # bool False must not alias null pointer qwords
    for fn, lbl in (
        (lambda: run_operation("putentity", Status(), False, b"k", b"v"),
         "putentity refuses bool False resolve"),
        (lambda: Status(INVALID_ARGUMENT, 0, False),
         "Status refuses bool False message"),
        (lambda: CfResolve(code=INVALID_ARGUMENT, message=False),
         "CfResolve refuses bool False message"),
    ):
        try:
            fn()
        except ValueError:
            check(True, lbl)
        else:
            check(False, lbl)


if __name__ == "__main__":
    sys.exit(main())
