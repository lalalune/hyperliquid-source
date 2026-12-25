"""Tests for the node #115 Find delegate vtable family model.

Run under plain python3 (pytest is not installed on this VM):
    python3 tests/test_delegate_vtable_115.py

The tests exercise dispatch outcomes end to end (inputs through the
model to observable outputs), not only pinned constants: Name /
NickName matching, the wrapped-object offsets, the resolver scan,
the slot-0x18/0x50/0x58/0x60 guards, the parse gates, the clock
slot-0x98 arithmetic and the unwrap chain. The packet's records.json
is the cross-check source for the vtable family data.
"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

import delegate_vtable_115 as m  # noqa: E402

PACKET = os.path.join(os.path.dirname(__file__), "..", "research",
                      "work-items", "RE-001-delegate-vtable-115")
RECORDS = json.load(open(os.path.join(PACKET, "records.json")))


MANGLED = {
    "EnvLogger": "N7rocksdb9EnvLoggerE",
    "Env": "N7rocksdb3EnvE",
    "SystemClockWrapper": "N7rocksdb18SystemClockWrapperE",
    "CompositeEnv": "N7rocksdb12CompositeEnvE",
    "CompositeEnvWrapper": "N7rocksdb19CompositeEnvWrapperE",
    "PosixClock": "*N7rocksdb12_GLOBAL__N_110PosixClockE",
    "PosixEnv": "*N7rocksdb12_GLOBAL__N_18PosixEnvE",
    "MockEnv": "N7rocksdb7MockEnvE",
    "EmulatedSystemClock": "N7rocksdb19EmulatedSystemClockE",
    "MockEnvDirectory": "*N7rocksdb12_GLOBAL__N_116MockEnvDirectoryE",
    "MockEnvFileLock": "*N7rocksdb12_GLOBAL__N_115MockEnvFileLockE",
    "TestMemLogger": "*N7rocksdb12_GLOBAL__N_113TestMemLoggerE",
    "AutoRollLogger": "N7rocksdb14AutoRollLoggerE",
    "StatisticsImpl": "N7rocksdb14StatisticsImplE",
    "ConfigurableMutableCFOptions": "N7rocksdb28ConfigurableMutableCFOptionsE",
    "ConfigurableCFOptions": "N7rocksdb21ConfigurableCFOptionsE",
    "Configurable": "N7rocksdb12ConfigurableE",
    "MutableDBConfigurable": "N7rocksdb21MutableDBConfigurableE",
    "DBOptionsConfigurable": "N7rocksdb21DBOptionsConfigurableE",
}


def test_vtable_bases_match_records():
    assert len(m.VTABLES) == 19
    assert len(RECORDS["vtables"]) == 19
    by_base = {v["vtable"]: v for v in RECORDS["vtables"]}
    for cls, base in m.VTABLES.items():
        rec = by_base["0x%x" % base]
        assert rec["nslots"] == m.NSLOTS[cls]
        assert rec["class"] == MANGLED[cls]


def test_vtable_slot_counts():
    assert m.NSLOTS["Env"] == 85
    assert m.NSLOTS["CompositeEnv"] == 85
    assert m.NSLOTS["CompositeEnvWrapper"] == 85
    assert m.NSLOTS["PosixEnv"] == 85
    assert m.NSLOTS["MockEnv"] == 85
    assert m.NSLOTS["SystemClockWrapper"] == 26
    assert m.NSLOTS["PosixClock"] == 26
    assert m.NSLOTS["EmulatedSystemClock"] == 26
    assert m.NSLOTS["StatisticsImpl"] == 32
    assert m.NSLOTS["Configurable"] == 14
    assert m.NSLOTS["ConfigurableCFOptions"] == 14
    assert m.NSLOTS["EnvLogger"] == 11
    assert m.NSLOTS["MockEnvDirectory"] == 6
    assert m.NSLOTS["MockEnvFileLock"] == 2


def test_name_literals():
    assert m.name("Env") == ""
    assert m.name("CompositeEnv") == ""
    assert m.name("CompositeEnvWrapper") == "CompositeEnv"
    assert m.name("PosixClock") == "DefaultClock"
    assert m.name("PosixEnv") == "PosixEnv"
    assert m.name("MockEnv") == "MockEnv"
    assert m.name("EmulatedSystemClock") == "TimeEmulatedSystemClock"
    assert m.name("StatisticsImpl") == "BasicStatistics"


def test_name_null_and_missing():
    # SystemClockWrapper's slot 0x70 is NULL (pure virtual).
    assert m.name("SystemClockWrapper") is None
    # Configurable and Logger tables have no slot 0x70 at all.
    for cls in ("Configurable", "ConfigurableCFOptions",
                "DBOptionsConfigurable", "EnvLogger", "TestMemLogger",
                "MockEnvDirectory", "MockEnvFileLock"):
        try:
            m.name(cls)
        except ValueError:
            pass
        else:
            raise AssertionError("name(%s) should raise" % cls)


def test_nickname_literals():
    assert m.nickname("PosixClock") == "PosixClock"
    assert m.nickname("PosixEnv") == "DefaultEnv"
    for cls in ("Env", "CompositeEnv", "CompositeEnvWrapper",
                "SystemClockWrapper", "MockEnv", "EmulatedSystemClock",
                "StatisticsImpl"):
        assert m.nickname(cls) == ""


def test_is_instance_of_name_match():
    assert m.is_instance_of("PosixEnv", "PosixEnv") == 1
    assert m.is_instance_of("PosixClock", "DefaultClock") == 1
    assert m.is_instance_of("StatisticsImpl", "BasicStatistics") == 1
    assert m.is_instance_of("MockEnv", "MockEnv") == 1
    assert m.is_instance_of("CompositeEnvWrapper", "CompositeEnv") == 1
    assert m.is_instance_of("EmulatedSystemClock",
                            "TimeEmulatedSystemClock") == 1


def test_is_instance_of_nickname_match():
    assert m.is_instance_of("PosixClock", "PosixClock") == 1
    assert m.is_instance_of("PosixEnv", "DefaultEnv") == 1


def test_is_instance_of_no_match():
    assert m.is_instance_of("PosixEnv", "PosixClock") == 0
    assert m.is_instance_of("PosixClock", "PosixEnv") == 0
    assert m.is_instance_of("StatisticsImpl", "BasicStatistic") == 0
    assert m.is_instance_of("StatisticsImpl", "BasicStatisticsX") == 0
    assert m.is_instance_of("MockEnv", "MockEnvX") == 0
    assert m.is_instance_of("Env", "PosixEnv") == 0


def test_is_instance_of_mockenv_compositeenv():
    # MockEnv and CompositeEnvWrapper override the canonical
    # (0x5fd6240): "CompositeEnv" returns 1 without reaching the
    # canonical, everything else falls through.
    assert m.is_instance_of("MockEnv", "CompositeEnv") == 1
    assert m.is_instance_of("CompositeEnvWrapper", "CompositeEnv") == 1
    assert m.is_instance_of("PosixEnv", "CompositeEnv") == 0
    assert m.is_instance_of("CompositeEnvWrapper", "MockEnv") == 0
    assert m.is_instance_of("MockEnv", "MockEnvX") == 0


def test_is_instance_of_empty_name():
    # 0x5d2e774 cmpq $0x0,0x8(%rsi) / je 0x5d2e810 (xor eax; ret):
    # an empty input is rejected before Name() or NickName() runs,
    # even where both are "".
    assert m.is_instance_of("Env", "") == 0
    assert m.is_instance_of("CompositeEnv", "") == 0
    assert m.is_instance_of("SystemClockWrapper", "") == 0
    assert m.is_instance_of("MockEnv", "") == 0


def test_is_instance_of_pure_virtual_name_raises():
    # 0x5d2e792 calls slot 0x70 for every non-empty candidate, before
    # NickName() is reached; on SystemClockWrapper (0x64cdd88 + 0x70)
    # the slot is __cxa_pure_virtual, so no result is ever returned.
    slot = [v for v in RECORDS["vtables"]
            if v["vtable"] == "0x64cdd88"][0]["slots"]["0x70"]
    assert slot["kind"] == "pure-virtual"
    for candidate in ("x", "SystemClockWrapper"):
        try:
            m.is_instance_of("SystemClockWrapper", candidate)
        except ValueError as exc:
            assert "pure virtual" in str(exc)
        else:
            raise AssertionError("SCW is_instance_of should raise")


def test_wrapped_object_is_a_qword():
    # mov 0x20/0x48/0x28(%rdi),%rax at 0x5fcc3f4 / 0x5fd4e74 /
    # 0x606fa34 load 64 bits: 1 << 64 is the null pointer.
    for cls, off in (("SystemClockWrapper", 0x20), ("MockEnv", 0x48),
                     ("StatisticsImpl", 0x28)):
        assert m.wrapped_object(cls, {off: 1 << 64}) == 0
        assert m.wrapped_object(cls, {off: (1 << 64) + 0x5555}) == 0x5555
        assert m.wrapped_object(cls, {off: 0x5555}) == 0x5555


def test_is_instance_of_canonical():
    for cls in ("Env", "CompositeEnv", "PosixClock", "PosixEnv",
                "EmulatedSystemClock", "SystemClockWrapper",
                "StatisticsImpl"):
        assert m.is_instance_of_canonical(cls) is True
    # MockEnv and CompositeEnvWrapper override slot 0x80 (0x5fd6240),
    # so both fail find_entry's canonical-IsInstanceOf check.
    assert m.is_instance_of_canonical("MockEnv") is False
    assert m.is_instance_of_canonical("CompositeEnvWrapper") is False


def test_wrapped_object_offsets():
    assert m.wrapped_object("Env", {0x20: 0x1111}) == 0
    assert m.wrapped_object("SystemClockWrapper", {0x20: 0x2222}) == 0x2222
    assert m.wrapped_object("EmulatedSystemClock", {0x20: 0x3333}) == 0x3333
    assert m.wrapped_object("CompositeEnvWrapper", {0x48: 0x4444}) == 0x4444
    assert m.wrapped_object("MockEnv", {0x48: 0x5555}) == 0x5555
    assert m.wrapped_object("StatisticsImpl", {0x28: 0x6666}) == 0x6666
    # A missing offset reads as null.
    assert m.wrapped_object("StatisticsImpl", {}) == 0
    assert m.wrapped_object("MockEnv", {0x20: 0x7777}) == 0


def test_zero_status():
    assert m.zero_status() == b"\x00" * 16
    assert len(m.zero_status()) == 16


def test_resolve_name_match_and_miss():
    records = [(b"alpha", 0x1000), (b"beta", 0x2000), (b"gamma", 0x3000)]
    assert m.resolve_name(records, b"alpha") == 0x1000
    assert m.resolve_name(records, b"beta") == 0x2000
    assert m.resolve_name(records, b"gamma") == 0x3000
    assert m.resolve_name(records, b"delta") is None
    assert m.resolve_name(records, b"alph") is None
    assert m.resolve_name(records, b"alphaX") is None
    assert m.resolve_name([], b"alpha") is None


def test_resolve_name_first_match_wins():
    records = [(b"dup", 0x1000), (b"dup", 0x2000)]
    assert m.resolve_name(records, b"dup") == 0x1000


def test_resolve_name_empty_and_long():
    records = [(b"", 0x1000), (b"x" * 40, 0x2000)]
    assert m.resolve_name(records, b"") == 0x1000
    assert m.resolve_name(records, b"x" * 40) == 0x2000
    assert m.resolve_name(records, b"x" * 39) is None


def test_dotted_name_strips_prefix():
    assert m.dotted_name("PosixEnv", "PosixEnv.log_level") == "log_level"
    assert m.dotted_name("PosixClock", "DefaultClock.now") == "now"
    assert m.dotted_name("StatisticsImpl", "BasicStatistics.x") == "x"
    # Env's Name() is "": the prefix is just ".".
    assert m.dotted_name("Env", ".log_level") == "log_level"


def test_dotted_name_no_prefix_falls_back():
    assert m.dotted_name("PosixEnv", "log_level") is None
    assert m.dotted_name("PosixEnv", "PosixEnvX.log") is None
    assert m.dotted_name("PosixEnv", "PosixEnv") is None
    # 0x609da14 lea 0x1(%rcx),%r9 / cmp %r8,%r9 / jae: a bare prefix
    # with nothing after the dot falls back too.
    assert m.dotted_name("PosixEnv", "PosixEnv.") is None
    assert m.dotted_name("Env", ".") is None
    assert m.dotted_name("Env", "log_level") is None


def test_dotted_name_null_name_raises():
    try:
        m.dotted_name("SystemClockWrapper", "x.y")
    except ValueError:
        pass
    else:
        raise AssertionError("SCW dotted_name should raise")


def test_get_option_id():
    name, status = m.get_option_id("id", "PosixEnv")
    assert name == "PosixEnv"
    assert status == b"\x00" * 16
    assert m.get_option_id("idx", "PosixEnv") is None
    assert m.get_option_id("", "PosixEnv") is None
    assert m.get_option_id("ID", "PosixEnv") is None


def test_configure_option_guards():
    # value +0x2c byte <= 1 returns 1 before anything else (0x609dc62).
    assert m.configure_option(0, object(), "a", "b") == ("return", 1, None)
    assert m.configure_option(1, object(), "a", "b") == ("return", 1, None)
    # A null delegate returns 0 (0x609dc7b).
    assert m.configure_option(3, None, "a", "b") == ("return", 0, None)
    # Matching names (r14b == 1): flags <= 2 returns 1, flags > 2
    # tail-jumps to Configurable::AreEquivalent 0x60996a0 (0x609dd0a).
    assert m.configure_option(2, object(), "x", "x") == ("return", 1, None)
    assert m.configure_option(3, object(), "x", "x") == ("forward", None, None)
    assert m.configure_option(9, object(), "x", "x") == ("forward", None, None)


def test_configure_option_mismatch():
    # Mismatch (0x609dd01 test %r14b,%r14b; je 0x609ddcd): rewrites
    # mismatch name to "id" and returns 0 (0x609dde8 xor %eax,%eax).
    assert m.configure_option(2, object(), "a", "b") == ("return", 0, "id")
    assert m.configure_option(3, object(), "a", "b") == ("return", 0, "id")
    assert m.configure_option(9, object(), "a", "b") == ("return", 0, "id")
    # The +0x2c flags are a byte (cmpb $1 / cmpb $2): bits above
    # the low byte are invisible, so 0x100 takes the <= 1 return,
    # 0x102 takes == 2 (return 1 on match), and 0x103 forwards on match.
    assert m.configure_option(0x100, object(), "a", "b") == \
        ("return", 1, None)
    assert m.configure_option(0x102, object(), "x", "x") == \
        ("return", 1, None)
    assert m.configure_option(0x103, object(), "x", "x") == \
        ("forward", None, None)


def test_set_option():
    # Kind byte 0 always forwards.
    assert m.set_option(0, False, "x") == ("forward",)
    assert m.set_option(0, True, "x") == ("forward",)
    # Kind != 0 with the changeable flag set forwards.
    assert m.set_option(1, True, "x") == ("forward",)
    assert m.set_option(7, True, "x") == ("forward",)
    # Kind != 0 with the flag clear reports the error.
    action, msg = m.set_option(1, False, "log_level")
    assert action == "error"
    assert msg == "Option not changeable: log_level"
    # The kind is the +0x04 byte (movzbl/test %al): 0x100 is kind 0
    # and forwards even with the changeable flag clear.
    assert m.set_option(0x100, False, "x") == ("forward",)
    # The changeable flag is bit 0 of the +0xb1 byte
    # (testb $1): a byte of 2 has it clear, 3 has it set.
    action, msg = m.set_option(1, 2, "log_level")
    assert action == "error"
    assert msg == "Option not changeable: log_level"
    assert m.set_option(1, 3, "x") == ("forward",)


def test_validate():
    assert m.validate(True, False, "log_level") == (1, "log_level")
    # The first check fails, the by-name fallback accepts: the
    # name is blanked (0x6095793) and 1 is returned.
    assert m.validate(False, True, "log_level") == (1, "")
    assert m.validate(True, True, "log_level") == (1, "log_level")
    # Both reject: 0x609577e returns the fallback's zero al and the
    # name stays as it was.
    assert m.validate(False, False, "log_level") == (0, "log_level")


def test_serialize_id():
    # Kind 1 or an empty id skips 0x60985e0, leaves the value string
    # empty and assigns the bare id to out (0x609df09).
    assert m.serialize_id("opts.", "PosixEnv", "val", 1, ";") == "PosixEnv"
    assert m.serialize_id("opts.", "", "val", 2, ";") == ""
    assert m.serialize_id("opts.", "", "val", 0, ";") == ""
    # Otherwise an empty serialization still yields the bare id ...
    assert m.serialize_id("opts.", "PosixEnv", "", 2, ";") == "PosixEnv"
    # ... and a non-empty one composes prefix + "id=" + id +
    # delimiter + value (0x609df78..0x609e069).
    assert m.serialize_id("opts.", "PosixEnv", "a=1", 2, ";") == \
        "opts.id=PosixEnv;a=1"
    assert m.serialize_id("", "PosixEnv", "a=1", 0, "; ") == \
        "id=PosixEnv; a=1"
    # The +0x28 kind is compared as a dword (cmpl $1).
    assert m.serialize_id("opts.", "PosixEnv", "val", 2**32 + 1, ";") == \
        "PosixEnv"
    assert m.serialize_id("opts.", "PosixEnv", "val", 2**32 + 2, ";") == \
        "opts.id=PosixEnv;val"


def test_parse_gate_28():
    def q(hi, lo):
        return (hi << 32) | lo
    # (high-4) > 1 is required: high 4 and 5 never fire.
    assert m.parse_gate_28(q(4, 6), True, True) is False
    assert m.parse_gate_28(q(5, 6), True, True) is False
    # A high dword of 0..3 wraps unsigned and also passes.
    assert m.parse_gate_28(q(0, 6), True, True) is True
    assert m.parse_gate_28(q(3, 6), True, True) is True
    # The 0x40 flag bit blocks the worker.
    assert m.parse_gate_28(q(6, 6), False, True) is False
    # +0xa0 non-null fires at high 6.
    assert m.parse_gate_28(q(6, 6), True, True) is True
    # +0xa0 null fires only for low 0x15/0x16.
    assert m.parse_gate_28(q(6, 0x15), True, False) is True
    assert m.parse_gate_28(q(6, 0x16), True, False) is True
    assert m.parse_gate_28(q(6, 0x17), True, False) is False
    assert m.parse_gate_28(q(6, 6), True, False) is False
    # The two halves are independent: high 6 with low 0x15 fires,
    # high 4 with low 0x15 does not.
    assert m.parse_gate_28(q(4, 0x15), True, False) is False


def test_parse_gate_30():
    def q(hi, lo):
        return (hi << 32) | lo
    assert m.parse_gate_30(q(4, 6), True) is False
    assert m.parse_gate_30(q(5, 6), True) is False
    # No 0x40 flag check here: high 6 with +0xc0 non-null fires.
    assert m.parse_gate_30(q(6, 6), True) is True
    # +0xc0 null fires only for low 0x15/0x16.
    assert m.parse_gate_30(q(6, 0x15), False) is True
    assert m.parse_gate_30(q(6, 0x16), False) is True
    assert m.parse_gate_30(q(6, 0x17), False) is False
    assert m.parse_gate_30(q(6, 6), False) is False
    # High-dword wraparound passes the first test too.
    assert m.parse_gate_30(q(0, 0x15), False) is True


def test_posix_clock_now():
    assert m.posix_clock_now(0, 0) == 0
    assert m.posix_clock_now(1, 500000) == 1500000
    assert m.posix_clock_now(1, 0) == 1000000
    assert m.posix_clock_now(0, 999999) == 999999
    # 2026-11-06 20:00 KST ~= 1794000000 s: a realistic epoch value.
    assert m.posix_clock_now(1794000000, 123456) == 1794000000123456
    # 0x5fe1562 imul / 0x5fe156a add on rax: the result is a qword.
    assert m.posix_clock_now(-1, 0) == 2**64 - 1000000
    assert m.posix_clock_now(-1, 1000000) == 0


def test_emulated_clock_now():
    # Flag clear: wrapped time + offset.
    assert m.emulated_clock_now(False, 1000000, 500) == 1000500
    # Flag set: the wrapped clock is not called, only the offset.
    assert m.emulated_clock_now(True, 1000000, 500) == 500
    assert m.emulated_clock_now(True, 0, 0) == 0
    assert m.emulated_clock_now(False, 0, 0) == 0
    # The +0x48 flag is a byte (movzbl/test %dl): 0x100 reads as
    # clear and the wrapped clock is used; 0x101 reads as set.
    assert m.emulated_clock_now(0x100, 1000000, 500) == 1000500
    assert m.emulated_clock_now(0x101, 1000000, 500) == 500


def test_unwrap_chain():
    unwrap = m.SLOT98_UNWRAP_SCW
    terminal = m.SLOT98_TERMINAL
    assert m.unwrap_chain([terminal]) == terminal
    assert m.unwrap_chain([unwrap, terminal]) == terminal
    assert m.unwrap_chain([unwrap, unwrap, terminal]) == terminal
    assert m.unwrap_chain([unwrap, unwrap, unwrap]) == unwrap
    assert m.unwrap_chain([]) is None
    # Ten unrolled levels: an 11th-level terminal is not reached.
    assert m.unwrap_chain([unwrap] * 10 + [terminal]) == unwrap


def test_slot78_is_name_as_string():
    # Every family table that reaches slot 0x78 uses the shared
    # 0x5d32a30 (Name() assigned into the sret string).
    for v in RECORDS["vtables"]:
        slot = v["slots"].get("0x78")
        if slot is None:
            continue
        assert slot["target"] == "0x5d32a30", v["vtable"]
        assert slot["kind"] == "function"


def test_slot80_canonical_except_mockenv():
    for v in RECORDS["vtables"]:
        slot = v["slots"].get("0x80")
        if slot is None:
            continue
        if v["vtable"] in ("0x64d1398", "0x64ce590"):
            # MockEnv and CompositeEnvWrapper share the 0x5fd6240
            # override ("CompositeEnv" returns 1, else canonical).
            assert slot["target"] == "0x5fd6240", v["vtable"]
        else:
            assert slot["target"] == "0x5d2e770", v["vtable"]


def test_records_cross_checks():
    assert RECORDS["task"] == "RE-001"
    assert RECORDS["artifact"]["sha256"] == (
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    assert RECORDS["census"]["typeinfo_objects"] == 701
    assert RECORDS["census"]["strict_vtables"] == 406
    assert RECORDS["census"]["caller_rows"] == 75
    assert len(RECORDS["interface_slots"]) == 18
    assert RECORDS["value_struct"]["size"] == 80
    # The GOT landmarks in the model match the packet.
    for got, target in m.GOT.items():
        rec = [g for g in RECORDS["got_landmarks"]
               if g["got"] == "0x%x" % got]
        assert len(rec) == 1
        assert rec[0]["target"] == "0x%x" % target
    # The literals in the model match the packet.
    for addr, text in RECORDS["literals"].items():
        assert m.NAME.get("PosixClock") == "DefaultClock"  # sanity
        assert text in ("", "id", "=", "Option not changeable: ",
                        "target=", "DefaultClock", "DefaultEnv",
                        "BasicStatistics", "CompositeEnv", "PosixEnv",
                        "PosixClock", "MockEnv",
                        "TimeEmulatedSystemClock")


def test_find_entry_constants():
    assert m.FIND_ENTRY == 0x609E510
    assert m.DELEGATE_IMPL == 0x6097110
    assert m.CREATE_HOST == 0x6077820
    assert m.IS_INSTANCE_OF == 0x5D2E770
    assert m.NAME_AS_STRING == 0x5D32A30
    assert m.ZERO_STATUS == 0x60956F0
    assert m.SLOT38_RESOLVER == 0x60958C0
    assert m.SLOT98_TERMINAL == 0x5FCC240
    assert m.GOT[0x64ECEB8] == m.IS_INSTANCE_OF
    assert m.GOT[0x64ED8B0] == m.SLOT98_TERMINAL


def _run_all():
    fns = [(n, f) for n, f in sorted(globals().items())
           if n.startswith("test_") and callable(f)]
    for name, fn in fns:
        fn()
        print("ok", name)
    print("all %d tests passed" % len(fns))



class ExactTypeControls(unittest.TestCase):
    def test_exact_operands(self):
        class Va(int):
            pass
        class Keys(list):
            pass
        class Text(str):
            pass
        class Got(tuple):
            pass
        class Map(dict):
            pass
        class Blob(bytes):
            pass
        self.assertEqual(m.vtable_base('Env'), 0x64CDAD0)
        self.assertEqual(m.name('PosixEnv'), 'PosixEnv')
        self.assertEqual(m.nickname('PosixEnv'), 'DefaultEnv')
        self.assertEqual(m.is_instance_of('PosixEnv', 'PosixEnv'), 1)
        self.assertEqual(m.is_instance_of('PosixEnv', 'Nope'), 0)
        self.assertTrue(m.is_instance_of_canonical('PosixEnv'))
        self.assertEqual(m.wrapped_object('MockEnv', {0x48: 7}), 7)
        self.assertEqual(m.resolve_name([(b'a', 1), (b'b', 2)], b'b'), 2)
        self.assertEqual(m.dotted_name('PosixEnv', 'PosixEnv.x'), 'x')
        self.assertEqual(m.get_option_id('id', 'PosixEnv'), ('PosixEnv', bytes(16)))
        self.assertEqual(m.configure_option(0, None, 'a', 'b'), ('return', 1, None))
        self.assertEqual(m.set_option(0, 0, 'x'), ('forward',))
        self.assertEqual(m.validate(True, False, 'x'), (1, 'x'))
        self.assertEqual(m.serialize_id('opt', 'del', 'val', 1, ';'), 'del')
        self.assertTrue(m.parse_gate_28(6 << 32, True, True))
        self.assertTrue(m.parse_gate_30(6 << 32, True))
        self.assertEqual(m.posix_clock_now(2, 3), 2000003)
        self.assertEqual(m.emulated_clock_now(1, 100, 5), 5)
        self.assertEqual(m.unwrap_chain([0x1234]), 0x1234)
        for fn, args in ((m.vtable_base, (Text('Env'),)),
                         (m.name, (Text('PosixEnv'),)),
                         (m.nickname, (Text('PosixEnv'),)),
                         (m.is_instance_of, (Text('PosixEnv'), 'PosixEnv')),
                         (m.is_instance_of, ('PosixEnv', Text('PosixEnv'))),
                         (m.is_instance_of_canonical, (Text('PosixEnv'),)),
                         (m.wrapped_object, (Text('MockEnv'), {0x48: 7})),
                         (m.wrapped_object, ('MockEnv', Map({0x48: 7}))),
                         (m.resolve_name, (Keys([(b'b', 2)]), b'b')),
                         (m.resolve_name, ([(b'b', 2)], Blob(b'b'))),
                         (m.resolve_name, ([(b'b', 2)], bytearray(b'b'))),
                         (m.dotted_name, (Text('PosixEnv'), 'PosixEnv.x')),
                         (m.dotted_name, ('PosixEnv', Text('PosixEnv.x'))),
                         (m.get_option_id, (Text('id'), 'PosixEnv')),
                         (m.get_option_id, ('id', Text('PosixEnv'))),
                         (m.configure_option, (True, None, 'a', 'b')),
                         (m.configure_option, (Va(0), None, 'a', 'b')),
                         (m.configure_option, (0, None, Text('a'), 'b')),
                         (m.set_option, (True, 0, 'x')),
                         (m.set_option, (0, 0, Text('x'))),
                         (m.validate, (1, False, 'x')),
                         (m.validate, (True, 0, 'x')),
                         (m.validate, (True, False, Text('x'))),
                         (m.serialize_id, (Text('opt'), 'del', 'val', 1, ';')),
                         (m.serialize_id, ('opt', 'del', 'val', True, ';')),
                         (m.parse_gate_28, (True, True, True)),
                         (m.parse_gate_28, (6 << 32, 1, True)),
                         (m.parse_gate_30, (Va(6 << 32), True)),
                         (m.parse_gate_30, (6 << 32, 1)),
                         (m.posix_clock_now, (True, 3)),
                         (m.posix_clock_now, (2, Va(3))),
                         (m.emulated_clock_now, (1, True, 5)),
                         (m.emulated_clock_now, (1, 100, Va(5))),
                         (m.unwrap_chain, (Keys([0x1234]),)),
                         (m.unwrap_chain, ((0x1234,),))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)

def test_wrapped_object_and_record_name_exact_keys():
    class Off(int):
        pass

    class Blob(bytes):
        pass

    # Float/int-subclass keys equal to the offset are not the
    # stored offset field: they read as missing (0).
    assert m.wrapped_object("MockEnv", {0x48: 7}) == 7
    assert m.wrapped_object("MockEnv", {float(0x48): 7}) == 0
    assert m.wrapped_object("MockEnv", {Off(0x48): 7}) == 0
    # Env has no wrapped offset and never reads fields.
    assert m.wrapped_object("Env", {float(0x20): 7}) == 0
    # A bytes-subclass record name is not an exact name_bytes.
    assert m.resolve_name([(b"a", 1)], b"a") == 1
    try:
        m.resolve_name([(Blob(b"a"), 1)], b"a")
    except ValueError:
        pass
    else:
        raise AssertionError("bytes-subclass record name accepted")
    # Records after a match stay unread.
    assert m.resolve_name([(b"a", 1), (Blob(b"b"), 2)], b"a") == 1


def test_exact_type_controls():
    import unittest as _ut
    result = _ut.TextTestRunner(verbosity=0).run(
        _ut.TestLoader().loadTestsFromTestCase(ExactTypeControls))
    assert result.wasSuccessful()

if __name__ == "__main__":
    _run_all()
