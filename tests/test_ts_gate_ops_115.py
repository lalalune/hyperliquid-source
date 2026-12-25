"""Tests for tools/ts_gate_ops_115.py.

Run directly (pytest is not installed on this VM):
    python3 tests/test_ts_gate_ops_115.py

Every expectation is grounded in the packet
research/work-items/RE-001-ts-gate-ops-115/: the record type
bytes and vtable slots come from the census and relocation
records, the error strings from the .rodata bytes they name,
and the pipeline order from the wrapper/impl/middle excerpts.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from ts_gate_ops_115 import (
    OPS, VTABLE_ADDR, TYPEINFO_NAME, MIDDLE_SLOTS, RECORD_TYPES,
    OK_STUB, GATE, RESOLVER, HEX_HELPER, NIBBLE, WRAPPERS, IMPLS,
    MIDDLES, INNERS,
    OK, INVALID_ARGUMENT,
    NO_CF_HANDLE_MSG, NO_TIMESTAMP_PREFIX, NO_TIMESTAMP_SUFFIX,
    TS_MISMATCH_PREFIX, TS_DISABLED_MSG, TS_SIZE_MISMATCH_MSG,
    READ_TS_PREFIX, READ_TS_SUFFIX,
    Status, Slice, nibble, hex_or_copy, Resolved, Factory, CfObj,
    gate, resolve, put_varint32, WriteBatch, middle, DbStub,
    run_operation,
)

CHECKS = [0]


def check(cond, label):
    CHECKS[0] += 1
    if not cond:
        raise AssertionError("check failed: %s" % label)


def test_status_layout():
    s = Status()
    check(s.ok() and s.code == 0 and s.subcode == 0
          and s.message is None, "OK status is code 0, no message")
    bad = Status(INVALID_ARGUMENT, 0, "x")
    copy = bad.copy()
    check(copy.code == INVALID_ARGUMENT and copy.message == "x",
          "wrapper copies a failure Status")


def test_nibble_and_hex():
    for n, expected in [(0, "0"), (9, "9"), (10, "A"), (15, "F")]:
        check(nibble(n) == expected, "nibble %d -> %s" % (n, expected))
    check(hex_or_copy(b"\x00\xff\xab", 0) == b"\x00\xff\xab",
          "hex_flag 0 copies verbatim")
    check(hex_or_copy(b"\x00\xff\xab", 1) == b"00FFAB",
          "hex_flag 1 gives UPPERCASE hex")
    check(hex_or_copy(b"", 1) == b"", "empty slice hexes to empty")
    try:
        nibble(16)
        check(False, "nibble rejects out-of-range input")
    except ValueError:
        check(True, "nibble rejects out-of-range input")


def test_gate_branches():
    ts = Slice(b"\x00" * 8)
    check(gate(None, ts, 0).message == NO_CF_HANDLE_MSG,
          "gate: null factory -> 'column family handle cannot be null'")
    f0 = Factory(Resolved(0), name="default")
    msg = gate(f0, ts, 0).message
    check(msg == NO_TIMESTAMP_PREFIX + "default" + NO_TIMESTAMP_SUFFIX,
          "gate: ts 0 -> does-not-enable-timestamp message")
    f8 = Factory(Resolved(8), name="default")
    check(gate(f8, ts, 0).ok(), "gate: matching size, flag 0 -> OK")
    msg = gate(f8, Slice(b"\x00" * 4), 0).message
    check(msg == TS_MISMATCH_PREFIX + "8, 4 given",
          "gate: mismatch names expect 8, given 4")
    check(gate(f8, ts, 1).ok(),
          "gate: flag 1 with empty low string -> OK (len 0 skips)")
    f_stub = Factory(Resolved(8), name="default", low=b"\x01\x02")
    check(gate(f_stub, ts, 1).ok(),
          "gate: flag 1, slot 0xc8 is the always-OK stub -> OK")

    def validator(_resolved, _ts_slice, _low):
        return -1

    f_bad = Factory(Resolved(8), name="default", low=b"\x01\x02",
                    )
    f_bad.resolved.slot_c8 = validator
    msg = gate(f_bad, ts, 1).message
    check(msg == READ_TS_PREFIX + "0000000000000000" +
          READ_TS_SUFFIX + "0102\n",
          "gate: validator < 0 -> read-timestamp message with trailing std::endl newline, hex uppercase")
    check(msg.endswith("\n"),
          "gate: 0x5e88e3f..0x5e88e50 appends std::endl ('\\n') before stringbuf::str()")

    def validator_ok(_resolved, _ts_slice, _low):
        return 0

    f_ok = Factory(Resolved(8), name="default", low=b"\x01\x02")
    f_ok.resolved.slot_c8 = validator_ok
    check(gate(f_ok, ts, 1).ok(),
          "gate: validator >= 0 -> OK")


def test_resolver_branches():
    ts = Slice(b"\x00" * 8)
    check(resolve(None, ts).message == NO_CF_HANDLE_MSG,
          "resolver: null cf -> 'column family handle cannot be null'")
    check(resolve(CfObj(0), ts).message == TS_DISABLED_MSG,
          "resolver: ts 0 -> 'timestamp disabled'")
    check(resolve(CfObj(8), Slice(b"\x00" * 4)).message ==
          TS_SIZE_MISMATCH_MSG,
          "resolver: size mismatch -> 'timestamp size mismatch'")
    check(resolve(CfObj(8), ts).ok(),
          "resolver: matching size -> OK")


def test_batch_init():
    b = WriteBatch(ts_size=8)
    check(bytes(b.rep) == b"\x00" * 12, "rep starts as 12 NUL bytes")
    check(b.sequence() == 0 and b.count() == 0,
          "rep header: sequence 0, count 0")
    check(b.ts_size == 8, "batch+0x38 holds the timestamp size")
    check(b.flag_22 == 0, "batch+0x22 starts 0")
    check(put_varint32(0) == b"\x00", "varint32 0")
    check(put_varint32(300) == b"\xac\x02", "varint32 300")


def test_middle_assembly():
    ts = Slice(b"\x11" * 8)
    key = Slice(b"key")
    value = Slice(b"val")
    end = Slice(b"end")
    # Put: key parts [key1, ts], value parts [value].
    b = WriteBatch(ts_size=8)
    status, rec = middle("put", b, CfObj(8, cf_id=0), key, ts, value)
    check(status.ok(), "middle put succeeds")
    check(b.flag_22 == 1, "middle sets batch+0x22 = 1")
    check(b.count() == 1, "one record appended")
    check(rec[0] == 0x01, "put record type default-CF 0x01")
    check(rec[1] == 11 and rec[2:5] == b"key",
          "put record: key length 11 (key 3 + ts 8), then key bytes")
    check(rec[5:13] == b"\x11" * 8,
          "put record carries the timestamp as the second key part")
    check(rec[13] == 3 and rec[14:17] == b"val",
          "put record carries the value")
    check(len(rec) == 17, "put record is 17 bytes total")
    # With a CF id the type byte flips and the id is encoded.
    b2 = WriteBatch(ts_size=8)
    status, rec = middle("put", b2, CfObj(8, cf_id=3), key, ts, value)
    check(rec[0] == 0x05 and rec[1] == 3,
          "put with cf_id 3: type 0x05 then varint id 3")
    # Delete: no value parts.
    b3 = WriteBatch(ts_size=8)
    status, rec = middle("delete", b3, CfObj(8), key, ts)
    check(rec[0] == 0x00 and len(rec) == 13,
          "delete record: type 0x00, key parts only (13 bytes)")
    # SingleDelete.
    b4 = WriteBatch(ts_size=8)
    status, rec = middle("singledelete", b4, CfObj(8), key, ts)
    check(rec[0] == 0x07, "singledelete record type 0x07")
    # DeleteRange: end-key parts [end1, ts].
    b5 = WriteBatch(ts_size=8)
    status, rec = middle("deleterange", b5, CfObj(8), key, ts, end)
    check(rec[0] == 0x0F, "deleterange record type 0x0f")
    check(rec[13] == 11 and rec[14:17] == b"end",
          "deleterange record carries the end key length (end 3 + ts 8) and bytes")
    check(rec[17:25] == b"\x11" * 8,
          "deleterange record appends ts to the end key too")
    check(len(rec) == 25, "deleterange record is 25 bytes total")
    # Merge.
    b6 = WriteBatch(ts_size=8)
    status, rec = middle("merge", b6, CfObj(8), key, ts, value)
    check(rec[0] == 0x02, "merge record type 0x02")
    # Resolver failure propagates and nothing is appended.
    b7 = WriteBatch(ts_size=8)
    status, rec = middle("put", b7, CfObj(0), key, ts, value)
    check(not status.ok() and status.message == TS_DISABLED_MSG,
          "middle propagates the resolver failure")
    check(b7.count() == 0 and b7.flag_22 == 0,
          "failed middle appends nothing and leaves +0x22 clear")


def test_tables_match_packet():
    check(VTABLE_ADDR == 0x64CD498, "WriteBatch vtable base")
    check(TYPEINFO_NAME == "rocksdb::WriteBatch",
          "typeinfo name")
    check(MIDDLE_SLOTS == {"put": 4, "delete": 15,
                            "singledelete": 20, "deleterange": 25,
                            "merge": 10},
          "middle vtable slots: put 4, delete 15, singledelete 20, "
          "deleterange 25, merge 10")
    check(RECORD_TYPES["put"] == (0x01, 0x05)
          and RECORD_TYPES["delete"] == (0x00, 0x04)
          and RECORD_TYPES["singledelete"] == (0x07, 0x08)
          and RECORD_TYPES["deleterange"] == (0x0F, 0x0E)
          and RECORD_TYPES["merge"] == (0x02, 0x06),
          "record type bytes match the packet")
    check(GATE == 0x5E882B0 and RESOLVER == 0x5FB6910
          and HEX_HELPER == 0x61C7E30 and NIBBLE == 0x61C7DA0,
          "gate / resolver / hex / nibble addresses")
    check(OK_STUB == 0x5D48400, "always-OK stub address")
    check(set(WRAPPERS) == set(OPS) and set(IMPLS) == set(OPS)
          and set(MIDDLES) == set(OPS) and set(INNERS) == set(OPS),
          "one wrapper, impl, middle and inner per operation")
    check(WRAPPERS["merge"] == 0x5E960A0
          and MIDDLES["merge"] == 0x5FC4220,
          "merge wrapper/middle are the fifth pair found this cycle")


def test_pipeline_success():
    ts = Slice(b"\x00" * 8)
    factory = Factory(Resolved(8), name="default")
    db = DbStub()
    out, batch, _db = run_operation(
        "put", factory, CfObj(8), ts, Slice(b"k"), Slice(b"v"),
        db=db)
    check(out.ok(), "pipeline put: out OK")
    check(batch is not None and batch.destroyed,
          "pipeline put: batch destroyed on the success path")
    check(batch.count() == 1 and batch.flag_22 == 1,
          "pipeline put: one record, +0x22 set")
    check(len(db.dispatches) == 1 and db.dispatches[0][0] == "put",
          "pipeline put: slot 0xe0 dispatch recorded once")
    check(db.dispatches[0][2] == 8,
          "pipeline put: dispatch sees the resolved ts size")
    # Every operation runs end to end.
    for op in OPS:
        extra = Slice(b"v") if op in ("put", "merge") else (
            Slice(b"e") if op == "deleterange" else None)
        out, batch, db2 = run_operation(
            op, factory, CfObj(8), ts, Slice(b"k"), extra)
        check(out.ok() and batch.count() == 1,
              "pipeline %s succeeds end to end" % op)


def test_pipeline_errors():
    ts = Slice(b"\x00" * 8)
    # Gate failure: no impl, no dispatch, batch never built.
    f0 = Factory(Resolved(0), name="default")
    out, batch, db = run_operation(
        "put", f0, CfObj(0), ts, Slice(b"k"), Slice(b"v"))
    check(not out.ok() and "does not enable timestamp" in out.message,
          "pipeline: gate failure surfaces the gate message")
    check(batch is None and db.dispatches == [],
          "pipeline: gate failure never reaches the impl/dispatch")
    # Resolver failure: batch built and destroyed, no dispatch.
    factory = Factory(Resolved(8), name="default")
    out, batch, db = run_operation(
        "put", factory, CfObj(0), ts, Slice(b"k"), Slice(b"v"))
    check(not out.ok() and out.message == TS_DISABLED_MSG,
          "pipeline: resolver failure surfaces 'timestamp disabled'")
    check(batch is not None and batch.destroyed
          and db.dispatches == [],
          "pipeline: resolver failure destroys the batch, no dispatch")
    # Size mismatch at the gate.
    out, batch, db = run_operation(
        "put", factory, CfObj(8), Slice(b"\x00" * 4), Slice(b"k"),
        Slice(b"v"))
    check(not out.ok() and "Timestamp sizes mismatch" in out.message,
          "pipeline: gate mismatch surfaces the mismatch message")


def test_gate_failure_copy_stops_at_nul():
    # The gate streams the name with its explicit length (0x5e88a1d /
    # 0x5e88a27), so its own Status keeps an embedded NUL. The wrapper
    # copies that message with 0x61cf610, whose strlen (0x61cf621)
    # stops at the first NUL.
    factory = Factory(Resolved(0), name="a\x00b")
    ts = Slice(b"\x00" * 8)
    raw = gate(factory, ts, 0)
    check(raw.message == NO_TIMESTAMP_PREFIX + "a\x00b" +
          NO_TIMESTAMP_SUFFIX, "gate message keeps the embedded NUL")
    for op in OPS:
        out, batch, db = run_operation(
            op, factory, CfObj(0), ts, Slice(b"k"), Slice(b"v"))
        check(out.code == INVALID_ARGUMENT and batch is None
              and db.dispatches == [], "%s: gate failure returned" % op)
        check(out.message == NO_TIMESTAMP_PREFIX + "a",
              "%s: wrapper copy stops at the first NUL" % op)
    # The slot 0xe0 Status is written straight into out, not strdup'd.
    out, _batch, _db = run_operation(
        "put", Factory(Resolved(8), name="cf"), CfObj(8), ts,
        Slice(b"k"), Slice(b"v"),
        db=DbStub(write_status=Status(INVALID_ARGUMENT, 0, "x\x00y")))
    check(out.message == "x\x00y", "dispatch status is not strdup'd")


def test_exactness_hardening():
    factory = Factory(Resolved(8), name="cf")
    for make in (lambda: Status(code=True),
                 lambda: Slice(8),
                 lambda: Slice("key"),
                 lambda: nibble(True),
                 lambda: hex_or_copy(b"\x01", "yes"),
                 lambda: Resolved(True),
                 lambda: CfObj(8, cf_id=1.0),
                 lambda: put_varint32(True),
                 lambda: put_varint32(-1),
                 lambda: CfObj(8, cf_id=-1),
                 lambda: WriteBatch().append_record(
                     "put", -1, [Slice(b"k")], [Slice(b"v")]),
                 lambda: gate(factory, Slice(b"12345678"), "flag"),
                 lambda: WriteBatch().append_record(
                     "bogus", 0, [Slice(b"k")]),
                 lambda: WriteBatch().append_record(
                     "put", True, [Slice(b"k")], [Slice(b"v")]),
                 lambda: WriteBatch().append_record(
                     "put", 0, [Slice(b"k")], None)):
        try:
            make()
        except ValueError:
            check(True, "non-exact spelling refused")
        else:
            check(False, "non-exact spelling refused")
    check(put_varint32((1 << 32) + 5) == put_varint32(5),
          "varint32 wraps at dword width")
    batch = WriteBatch()
    before = bytes(batch.rep)
    try:
        batch.append_record("put", 0, [Slice(b"k")], ["not-a-slice"])
    except ValueError:
        check(bytes(batch.rep) == before and batch.count() == 0,
              "refused append leaves batch untouched")
    else:
        check(False, "refused append leaves batch untouched")


def test_exact_op_slice_and_parts():
    class OpStr(str):
        pass

    class LyingSlice(Slice):
        def __len__(self):
            return 8

    factory = Factory(Resolved(8), name="cf")
    # A str-subclass op and an unhashable op refuse as ValueError
    # everywhere, before any gate validator/dispatch side effect.
    for make in (
            lambda: WriteBatch().append_record(
                OpStr("put"), 0, [Slice(b"k")], [Slice(b"v")]),
            lambda: WriteBatch().append_record(
                ["put"], 0, [Slice(b"k")], [Slice(b"v")]),
            lambda: run_operation(
                OpStr("put"), factory, CfObj(8),
                Slice(b"12345678"), Slice(b"k"), Slice(b"v")),
            lambda: gate(factory, LyingSlice(b"short"), 0),
            lambda: resolve(CfObj(8), LyingSlice(b"short")),
            lambda: WriteBatch().append_record(
                "put", 0, {Slice(b"k"): 1}, [Slice(b"v")]),
            lambda: WriteBatch().append_record(
                "put", 0, (Slice(b"k") for _ in range(1)),
                [Slice(b"v")]),
            lambda: WriteBatch().append_record(
                "put", 0, [LyingSlice(b"k")], [Slice(b"v")])):
        try:
            make()
        except ValueError:
            check(True, "shape-blind op/slice/parts refused")
        else:
            check(False, "shape-blind op/slice/parts refused")
    # Tuple parts stay valid.
    batch = WriteBatch()
    batch.append_record("put", 0, (Slice(b"k"),), (Slice(b"v"),))
    check(batch.count() == 1, "tuple parts array still appends")
    # The model restores batch+0x22 for a malformed synthetic id.
    batch = WriteBatch()
    cf = CfObj(8)
    cf.cf_id = True
    try:
        middle("put", batch, cf, Slice(b"k"),
               Slice(b"12345678"), Slice(b"v"))
    except ValueError:
        check(batch.flag_22 == 0 and batch.count() == 0,
              "refused middle leaves batch unflagged")
    else:
        check(False, "refused middle leaves batch unflagged")


def test_flag_visible_before_slot_18():
    # 0x5fbf820, 0x5fc0537, 0x5fc1227, 0x5fc20d3 and 0x5fc4270.
    for op in OPS:
        batch = WriteBatch()
        seen = []

        class WatchingCF(CfObj):
            def describe(self):
                seen.append(("resolve", batch.flag_22, batch.count()))
                return super().describe()

            def cf_id_of(self):
                seen.append(("id", batch.flag_22, batch.count()))
                return super().cf_id_of()

        status, rec = middle(op, batch, WatchingCF(1, 3),
                             Slice(b"k"), Slice(b"t"), Slice(b"v"))
        check(seen == [("resolve", 0, 0), ("id", 1, 0)],
              op + " sets +0x22 between resolver and id slot")
        check(status.ok() and batch.records == [rec] and batch.count() == 1,
              op + " appends after the id slot")


def test_disabled_timestamp_skips_slice_and_key_reads():
    # Both size tests precede the first load from the timestamp.
    unread = object()
    check("does not enable timestamp" in
          gate(Factory(Resolved(0)), unread, unread).message,
          "disabled gate skips slice and flag")
    check(resolve(CfObj(0), unread).message == TS_DISABLED_MSG,
          "disabled resolver skips slice")
    for op in OPS:
        batch = WriteBatch()
        status, rec = middle(op, batch, CfObj(2), unread, Slice(b"t"), unread)
        check(status.message == TS_SIZE_MISMATCH_MSG and rec is None
              and not batch.flag_22 and not batch.count(),
              op + " resolver failure skips key and extra slices")


def test_validator_uses_sign_bit_of_eax():
    # 0x5e88d43 tests EAX before jns, including on oversized results.
    for verdict, ok in ((0x7fffffff, True), (0x80000000, False),
                        (0xffffffff, False), (1 << 32, True),
                        (-(1 << 32), True), (-1, False)):
        f = Factory(Resolved(1, lambda *_: verdict), low=b"x")
        check(gate(f, Slice(b"t"), 1).ok() == ok,
              "signed low dword of validator result")


def test_timestamp_size_uses_qword():
    check(gate(Factory(Resolved((1 << 64) + 1)), Slice(b"a"), 0).ok(),
          "gate size comparison uses a qword")
    check(resolve(CfObj(1 << 64), Slice(b"a")).message == TS_DISABLED_MSG,
          "resolver tests low qword for zero")


def test_destroyed_batch_refuses_reuse():
    factory = Factory(Resolved(8))
    cf = CfObj(8)
    ts = Slice(b"12345678")
    _status, batch, db = run_operation(
        "put", factory, cf, ts, Slice(b"k"), Slice(b"v"))
    check(batch.destroyed and batch.count() == 1
          and len(db.dispatches) == 1, "pipeline destroys its batch")
    for label, reuse in (
            ("append", lambda: batch.append_record(
                "delete", 0, [Slice(b"x")])),
            ("middle", lambda: middle(
                "put", batch, cf, Slice(b"k2"), ts, Slice(b"v2"))),
            ("dispatch", lambda: db.write(Status(), batch, "put"))):
        try:
            reuse()
            check(False, "destroyed batch refuses %s" % label)
        except ValueError:
            check(True, "destroyed batch refuses %s" % label)
    check(batch.count() == 1 and len(db.dispatches) == 1
          and batch.flag_22 == 1,
          "refused reuse moves neither count, flag nor dispatches")
    batch.destroyed = 256
    try:
        batch.append_record("delete", 0, [Slice(b"x")])
        check(False, "destroyed flag must be exact")
    except ValueError:
        check(True, "destroyed flag must be exact")


def test_exact_shapes_0845():
    # Pinned dispatch tables are read-only: rewriting a record
    # type between ops must refuse, and the appended record
    # keeps its pinned type byte.
    for table in (MIDDLE_SLOTS, RECORD_TYPES, WRAPPERS, IMPLS,
                  MIDDLES, INNERS):
        try:
            table["put"] = 0
        except TypeError:
            check(True, "dispatch table read-only 0845")
        else:
            check(False, "dispatch table read-only 0845")
    batch = WriteBatch()
    record = batch.append_record("put", 0, [Slice(b"k")],
                                 [Slice(b"v")])
    check(record[0] == 0x01, "put record type still pinned")
    # Subclass spellings of the modelled objects/buffers refuse.
    class SubBytes(bytes):
        pass
    class SubFactory(Factory):
        pass
    class SubBatch(WriteBatch):
        pass
    class SubDb(DbStub):
        pass
    factory = Factory(Resolved(1), name="cf")
    for make in (lambda: Slice(SubBytes(b"k")),
                 lambda: hex_or_copy(SubBytes(b"\x01"), 1),
                 lambda: Factory(type('SubResolved', (Resolved,), {})(1)),
                 lambda: gate(SubFactory(Resolved(1)),
                              Slice(b"t"), 0),
                 lambda: middle("put", SubBatch(), CfObj(1),
                                Slice(b"k"), Slice(b"t"),
                                Slice(b"v")),
                 lambda: run_operation("put", factory, CfObj(1),
                                       Slice(b"t"), Slice(b"k"),
                                       Slice(b"v"), db=SubDb())):
        try:
            make()
        except ValueError:
            check(True, "subclass spelling refused 0845")
        else:
            check(False, "subclass spelling refused 0845")

def test_zero_pointer_qwords():
    ts = Slice(b"\x01" * 8)
    for z in (0, 1 << 64):
        # 0x5e882d7: null factory pointer qword -> InvalidArgument
        st = gate(z, ts, 0)
        check(st.code == INVALID_ARGUMENT and st.message == NO_CF_HANDLE_MSG,
              "gate treats zero factory qword %r as null" % (z,))
        # 0x5fb6929: null cf_obj pointer qword -> InvalidArgument
        st2 = resolve(z, ts)
        check(st2.code == INVALID_ARGUMENT and st2.message == NO_CF_HANDLE_MSG,
              "resolve treats zero cf_obj qword %r as null" % (z,))
        # Status +0x08 message pointer qword in __init__ and copy()
        s = Status(INVALID_ARGUMENT, 0, z)
        check(s.message is None, "Status normalizes zero message qword %r" % (z,))
        s.message = z
        cp = s.copy()
        check(cp.code == INVALID_ARGUMENT and cp.message is None,
              "Status.copy treats mutated zero message qword %r as null" % (z,))
    # bool False must not alias null pointer qwords
    for fn, label in (
        (lambda: gate(False, ts, 0), "gate refuses bool False factory"),
        (lambda: resolve(False, ts), "resolve refuses bool False cf_obj"),
        (lambda: Status(INVALID_ARGUMENT, 0, False), "Status refuses bool False message"),
    ):
        try:
            fn()
        except ValueError:
            check(True, label)
        else:
            check(False, label)


def main():
    test_status_layout()
    test_nibble_and_hex()
    test_gate_branches()
    test_resolver_branches()
    test_batch_init()
    test_middle_assembly()
    test_tables_match_packet()
    test_pipeline_success()
    test_pipeline_errors()
    test_gate_failure_copy_stops_at_nul()
    test_exactness_hardening()
    test_exact_op_slice_and_parts()
    test_flag_visible_before_slot_18()
    test_disabled_timestamp_skips_slice_and_key_reads()
    test_validator_uses_sign_bit_of_eax()
    test_timestamp_size_uses_qword()
    test_destroyed_batch_refuses_reuse()
    test_exact_shapes_0845()
    test_zero_pointer_qwords()
    # A multi-dimensional (or 0-d) C-contiguous memoryview must
    # refuse: cast("B") would flatten it into a byte string
    # nobody supplied flat.
    import ts_gate_ops_115 as _mod
    _flat = bytes(range(64))
    for _view in (memoryview(_flat).cast('B', shape=[8, 8]),
                  memoryview(_flat).cast('B', shape=[64, 1]),
                  memoryview(b'a').cast('B', shape=[])):
        try:
            _mod._bytes(_view, 'buffer')
        except ValueError:
            check(True, 'multi-dimensional memoryview refused')
        else:
            check(False, 'multi-dimensional memoryview refused')
    check(_mod._bytes(memoryview(_flat), 'buffer') == _flat, 'plain 1-D memoryview still reads')
    check(_mod._bytes(memoryview(b'abcd').cast('H'), 'buffer') == b'abcd', 'wide-format 1-D memoryview still reads')

    # Status.ok() checks only the low byte (cmpb $0x0 at 0x5e9484d/0x5e94720/0x5fbf812).
    check(Status(code=0x0100).ok(), "Status.ok() checks low byte only")
    check(not Status(code=0x0104).ok(), "Status.ok() false when low byte nonzero")
    # run_operation propagates the Status returned by slot 0xe0 (0x5e94736).
    err_db = DbStub(write_status=Status(INVALID_ARGUMENT, 0, "io error"))
    w_out, w_batch, _ = run_operation(
        "put", Factory(Resolved(8), name="cf"), CfObj(8),
        Slice(b"\x00" * 8), Slice(b"k"), Slice(b"v"), db=err_db)
    check(not w_out.ok() and w_out.message == "io error" and w_batch.destroyed,
          "run_operation propagates db.write status and still destroys batch")

    print("all %d checks passed" % CHECKS[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
