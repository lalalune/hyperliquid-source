"""Tests for the node #115 parse-then-apply wrapper model (RE-001)."""
import os
import sys
from decimal import Decimal
from fractions import Fraction

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from parse_then_apply_wrapper_115 import (
    INVALID_ARGUMENT,
    NOT_FOUND,
    OK,
    Status,
    apply_loop,
    parse_kv_text,
    parse_then_apply,
)

TYPE_INFO = {
    "max_open_files": {"offset": 0x40, "type": 1, "verification": 0},
    "create_if_missing": {"offset": 0x00, "type": 1, "verification": 0},
    "rate_limiter": {"offset": 0x10, "type": 26, "verification": 4},
}


def test_empty_input_is_ok_and_applies_nothing():
    st, applied, ov, destroyed = parse_then_apply("", TYPE_INFO)
    assert st.ok and st.code == OK
    assert applied == {} and destroyed is True


def test_plain_pair_applies():
    st, applied, ov, destroyed = parse_then_apply("max_open_files=100", TYPE_INFO)
    assert st.ok
    assert applied == {"max_open_files": "100"}
    assert destroyed is True


def test_braced_input_is_unwrapped():
    st, applied, ov, destroyed = parse_then_apply("{max_open_files=100;create_if_missing=true}", TYPE_INFO)
    assert st.ok
    assert applied == {"max_open_files": "100", "create_if_missing": "true"}


def test_duplicate_key_last_wins():
    st, applied, ov, destroyed = parse_then_apply("max_open_files=1;max_open_files=2", TYPE_INFO)
    assert st.ok
    assert applied == {"max_open_files": "2"}


def test_parse_error_propagates_verbatim_and_applies_nothing():
    st, applied, ov, destroyed = parse_then_apply("max_open_files", TYPE_INFO)
    assert st.code == INVALID_ARGUMENT
    assert st.message == "Mismatched key value pair, '=' expected"
    assert applied == {}
    assert destroyed is True


def test_parse_error_on_later_segment_discards_earlier_pairs():
    st, applied, ov, destroyed = parse_then_apply("max_open_files=1;noequals", TYPE_INFO)
    assert st.code == INVALID_ARGUMENT
    assert applied == {}


def test_unexpected_char_in_key():
    st, applied, ov, destroyed = parse_then_apply("a;b=2", TYPE_INFO)
    assert st.code == INVALID_ARGUMENT
    assert st.message == "Unexpected char in key"
    assert applied == {}


def test_empty_key():
    st, applied, ov, destroyed = parse_then_apply("=1", TYPE_INFO)
    assert st.code == INVALID_ARGUMENT
    assert st.message == "Empty key found"


def test_verification_4_entry_is_skipped():
    st, applied, ov, destroyed = parse_then_apply("rate_limiter=x", TYPE_INFO)
    assert st.ok
    assert applied == {}


def test_unknown_key_diverts_into_overflow_map():
    overflow = {}
    st, applied, ov, destroyed = parse_then_apply(
        "max_open_files=1;custom_opt=zzz", TYPE_INFO, overflow=overflow)
    assert st.ok
    assert applied == {"max_open_files": "1"}
    assert ov == {"custom_opt": "zzz"}


def test_unknown_key_errors_when_overflow_is_null():
    st, applied, ov, destroyed = parse_then_apply(
        "max_open_files=1;custom_opt=zzz", TYPE_INFO, overflow=None)
    assert st.code == NOT_FOUND
    assert st.message == "Unrecognized option: custom_opt"
    assert applied == {"max_open_files": "1"}


def test_unknown_key_skipped_when_options_base_byte_is_nonzero():
    st, applied, ov, destroyed = parse_then_apply(
        "custom_opt=zzz", TYPE_INFO, options_base_first_byte=1, overflow=None)
    assert st.ok
    assert applied == {}


def test_null_arg5_faults_on_value_parse_path():
    st, applied, ov, destroyed = parse_then_apply(
        "max_open_files=1", TYPE_INFO, arg5=None)
    assert st.code == NOT_FOUND
    assert st.message == "Could not find option: max_open_files"
    assert applied == {}


def test_null_arg5_does_not_fault_for_verification_4():
    st, applied, ov, destroyed = parse_then_apply(
        "rate_limiter=x", TYPE_INFO, arg5=None)
    assert st.ok


def test_apply_stops_at_first_failure_keeping_earlier_applies():
    st, applied, ov, destroyed = parse_then_apply(
        "max_open_files=1;custom_opt=zzz;create_if_missing=true",
        TYPE_INFO, overflow=None)
    assert st.code == NOT_FOUND
    assert applied == {"max_open_files": "1"}


def test_parse_kv_text_matches_pinned_algorithm():
    st, entries = parse_kv_text("a=1;b=2")
    assert st.ok and entries == {"a": "1", "b": "2"}
    st, entries = parse_kv_text("  { a=1 }  ")
    assert st.ok and entries == {"a": "1"}


def test_wide_options_base_byte_reads_as_zero():
    for wide in (256, -256):
        st, applied, ov, destroyed = parse_then_apply(
            "custom_opt=zzz", TYPE_INFO,
            options_base_first_byte=wide, overflow=None)
        assert st.code == NOT_FOUND
        assert st.message == "Unrecognized option: custom_opt"
        assert applied == {}


def test_wide_options_base_byte_reads_as_one():
    st, applied, ov, destroyed = parse_then_apply(
        "custom_opt=zzz", TYPE_INFO,
        options_base_first_byte=257, overflow=None)
    assert st.ok and applied == {}


def test_bool_options_base_byte_raises_on_unknown_arm():
    try:
        parse_then_apply("custom_opt=zzz", TYPE_INFO,
                         options_base_first_byte=True, overflow=None)
    except ValueError:
        pass
    else:
        raise AssertionError("bool options base byte accepted")


def test_options_base_byte_unread_off_the_unknown_arm():
    st, applied, ov, destroyed = parse_then_apply(
        "max_open_files=1", TYPE_INFO, options_base_first_byte=True)
    assert st.ok and applied == {"max_open_files": "1"}
    overflow = {}
    st, applied, ov, destroyed = parse_then_apply(
        "custom_opt=zzz", TYPE_INFO,
        options_base_first_byte=True, overflow=overflow)
    assert st.ok and ov == {"custom_opt": "zzz"}


def test_whitespace_key_after_separator_is_kept():
    # The trim 0x61d11f0 keeps the last character of whitespace.
    for text, key in (("a=1; =2", " "), ("a=1; \t=2", "\t"), ("{a=1; =2}", " ")):
        st, entries = parse_kv_text(text)
        assert st.ok and entries == {"a": "1", key: "2"}, text
    st, applied, ov, destroyed = parse_then_apply(
        "max_open_files=1; =2", TYPE_INFO)
    assert st.code == NOT_FOUND and applied == {"max_open_files": "1"}
    assert st.message == "Unrecognized option:  "


def test_null_qword_arg5_faults_on_value_parse_path():
    # arg5 is an opaque pointer the per-entry apply requires
    # non-null: a plain 0 (or 2**64 wrapping to it) is the null
    # arg5 that returns kNotFound, exactly like None, instead of
    # applying the entry. Verification-4 entries still skip.
    for null_qword in (0, 2 ** 64):
        st, applied, ov, destroyed = parse_then_apply(
            "max_open_files=1", TYPE_INFO, arg5=null_qword)
        assert st.code == NOT_FOUND
        assert st.message == "Could not find option: max_open_files"
        assert applied == {}
        st, applied, ov, destroyed = parse_then_apply(
            "rate_limiter=x", TYPE_INFO, arg5=null_qword)
        assert st.ok and applied == {}


def test_not_found_status_omits_separator_for_empty_second_slice():
    # 0x61cf6df checks the second length before the 0x203a store.
    # Exercise the apply loop directly since the text parser rejects an empty key.
    for records, message in (({}, "Unrecognized option"),
                             ({"": {"verification": 0}}, "Could not find option")):
        st, applied, _ = apply_loop({"": "value"}, records, 0, 0, None)
        assert st.code == NOT_FOUND and st.message == message and applied == {}


def test_apply_loop_exact_shapes_refuse():
    def refuses(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("expected ValueError")

    class LyingDict(dict):
        def get(self, key, default=None):
            return {"verification": 4}

    class KeyStr(str):
        pass

    # A float 4.0 spelled the verification-4 skip by equality.
    refuses(lambda: apply_loop(
        {"max_open_files": "1"},
        {"max_open_files": {"verification": 4.0}}, 0, "ctx", None))
    refuses(lambda: apply_loop(
        {"max_open_files": "1"}, LyingDict(TYPE_INFO), 0, "ctx", None))
    refuses(lambda: apply_loop(
        LyingDict({"max_open_files": "1"}), TYPE_INFO, 0, "ctx", None))
    refuses(lambda: apply_loop(
        {KeyStr("max_open_files"): "1"}, TYPE_INFO, 0, "ctx", None))
    refuses(lambda: apply_loop(
        {"max_open_files": 1}, TYPE_INFO, 0, "ctx", None))
    overflow = LyingDict()
    refuses(lambda: apply_loop(
        {"custom_opt": "zzz"}, TYPE_INFO, 0, "ctx", overflow))
    assert dict(overflow) == {}
    # Unread shapes stay unread: empty map, verification-4 value.
    st, applied, _ = apply_loop({}, "junk", 0, None, None)
    assert st.ok and applied == {}
    st, applied, _ = apply_loop(
        {"rate_limiter": 123}, TYPE_INFO, 0, None, None)
    assert st.ok and applied == {}


def test_numeric_arg5_spellings_refuse_on_value_parse_path():
    # arg5 is a pointer qword: False, 0.0 and an int subclass
    # wrapping to 0 alias the null arg5 by value but are not
    # exact pointer spellings, so they must refuse instead of
    # applying the entry as a live pointer. Arms that never
    # read arg5 (verification-4 skip) stay unread.
    class EvilInt(int):
        pass

    for bad in (False, True, 0.0, 1.5, EvilInt(0), Decimal(0), Fraction(0), complex(0), Decimal(1)):
        try:
            parse_then_apply("max_open_files=1", TYPE_INFO, arg5=bad)
        except ValueError:
            pass
        else:
            raise AssertionError("numeric arg5 spelling accepted: %r" % (bad,))
    st, applied, ov, destroyed = parse_then_apply(
        "rate_limiter=x", TYPE_INFO, arg5=False)
    assert st.ok and applied == {}


def test_status_ok_byte_width_0x60c1c33():
    # fn-60c1bb0-wrapper.objdump.txt 0x60c1c33: cmpb $0x0,(%rsp)
    # fn-60c18b0-apply-loop.objdump.txt 0x60c1962/0x60c1a81: movzbl 0x40(%rsp),%eax; test %al,%al
    from parse_then_apply_wrapper_115 import Status
    assert Status(0x100).ok is True
    assert Status(0x101).ok is False
    st = Status(0)
    st.code = 0x200
    assert st.ok is True
    st.code = 0x204
    assert st.ok is False


test_status_ok_byte_width_0x60c1c33()


def test_parse_kv_and_verification_native_widths():
    import parse_then_apply_wrapper_115 as mod
    # OptionTypeInfo::verification_ (+0xd4) is a 32-bit dword: (1<<32)|4 skips.
    st, applied, _ov = apply_loop(
        {"opt": "val"},
        {"opt": {"verification": (1 << 32) | 4}},
        0, None, None,
    )
    assert st.ok and applied == {}
    # parse_kv_text must check low Status byte (cmpb $0x0,(%rsp) at 0x60c1c33).
    orig_parse = mod.parse
    try:
        mod.parse = lambda _t: (0x100, "", {"k": "v"})
        st2, entries2 = mod.parse_kv_text("k=v")
        assert st2.ok and entries2 == {"k": "v"}
    finally:
        mod.parse = orig_parse


test_parse_kv_and_verification_native_widths()
