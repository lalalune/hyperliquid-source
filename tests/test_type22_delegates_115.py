"""Tests for the RE-001 type-22 delegate + serializer helper model (node #115).

Expectations are grounded in the binary: the pinned addresses, literals,
and branch rules in research/work-items/RE-001-type22-delegates-115/
records.json and the whole-function objdump excerpts there.
"""
import sys
import pytest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from type22_delegates_115 import (  # noqa: E402
    ARTIFACT_SHA256,
    DEREF_FLAG_MASK,
    FLAG_0X100,
    brace_wrap,
    delegate_decision,
    ends_with,
    resolve_field,
    slot12_emit,
    status_not_changeable,
    status_ok,
    string_compare,
)


def test_artifact_digest():
    assert ARTIFACT_SHA256 == (
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    )


def test_resolve_field_deref_gate():
    store = {0x1008: "target-obj"}
    # flags 0x200 / 0x400 / 0x800 each deref once; no bit -> field address.
    for flags in (0x200, 0x400, 0x800, 0xE00):
        assert resolve_field(store, 0x1000, 0x8, flags) == "target-obj"
    assert resolve_field(store, 0x1000, 0x8, 0x100) == 0x1008
    assert resolve_field(store, 0x1000, 0x8, 0x0) == 0x1008
    # Null options-base -> null target.
    assert resolve_field(store, None, 0x8, 0xE00) is None
    assert resolve_field({0x1008: None}, 0x1000, 0x8, 0x200) is None
    with pytest.raises(KeyError):
        resolve_field({}, 0x1000, 0x8, 0x200)
    assert resolve_field({}, 0, 8, 0) is None
    assert resolve_field({}, 0x1000, 0xffffffff, 0) == 0xfff


def test_deref_flag_mask():
    assert DEREF_FLAG_MASK == 0xE00
    assert FLAG_0X100 == 0x100


def test_ends_with():
    assert ends_with("table_factory.id", ".id") is True
    assert ends_with("table_factory", ".id") is False
    assert ends_with(".id", ".id") is True
    assert ends_with("id", ".id") is False
    assert ends_with("", ".id") is False
    assert ends_with("x", "") is True


def test_string_compare_is_a_prefix_predicate():
    assert string_compare("abc", "abc") is True
    assert string_compare("abcd", "abc") is True
    assert string_compare("abc", "abd") is False
    assert string_compare("ab", "abc") is False
    assert string_compare("anything", "") is True
    assert string_compare(b"\xff\x00z", b"\xff\x00") is True
    assert string_compare("éclair", "é") is True


def test_slot12_emit():
    # Long path: all three gates pass.
    assert slot12_emit("", "bbt", ";", "opt=1", 0) == "id=bbt;opt=1"
    assert slot12_emit("pre;", "bbt", ";", "opt=1", 0) == "pre;id=bbt;opt=1"
    # config+0x28 == 1 -> bare id.
    assert slot12_emit("", "bbt", ";", "opt=1", 1) == "bbt"
    # Empty id -> bare id (empty).
    assert slot12_emit("", "", ";", "opt=1", 0) == ""
    # Empty nested options -> bare id (long-path emission skipped).
    assert slot12_emit("", "bbt", ";", "", 0) == "bbt"


def test_brace_wrap():
    assert brace_wrap("") == ""
    assert brace_wrap("id=bbt") == "{id=bbt}"
    assert brace_wrap("plain") == "plain"
    assert brace_wrap("a=b;c=d") == "{a=b;c=d}"
    assert brace_wrap("=") == "{=}"


def test_statuses():
    assert status_ok() == (0, "")
    code, msg = status_not_changeable("comparator")
    assert code == 4
    assert msg == "Option not changeable: comparator"


def _dec(**kw):
    base = dict(flags=0x100, config_plus4=0,
                name="table_factory", remaining_key="", value="",
                target_id="bbt")
    base.update(kw)
    return delegate_decision(**base)


def test_delegate_key_equals_name():
    kind, _ = _dec(remaining_key="table_factory")
    assert kind == "configure_slot10"


def test_delegate_key_is_id():
    kind, _ = _dec(remaining_key="id")
    assert kind == "configure_slot10"


def test_delegate_dot_id_match():
    kind, _ = _dec(name="table_factory.id", value="bbt")
    assert kind == "configure_slot10"


def test_delegate_dot_id_mismatch():
    kind, _ = _dec(name="table_factory.id", value="other")
    assert kind == "configure_slot10"


def test_delegate_empty_value_ok():
    kind, status = _dec(value="")
    assert kind == "ok"
    assert status == (0, "")


def test_delegate_id_prefix_mismatch_reaches_slot10():
    kind, _ = _dec(value="x", remaining_key="other.setting")
    assert kind == "configure_slot10"


def test_delegate_matching_prefix_with_equals():
    kind, _ = _dec(value="k=v", remaining_key="bbt.setting")
    assert kind == "set_via_equals"


def test_delegate_matching_prefix_without_equals():
    kind, _ = _dec(value="kv", remaining_key="bbt.setting")
    assert kind == "forward_no_equals"


def test_delegate_null_target_goes_slot10():
    kind, _ = _dec(value="x", target_is_null=True)
    assert kind == "configure_slot10"


def test_delegate_config_plus4_nonzero_target_null():
    # flags-0x100 clear, ConfigOptions+0x04 != 0, resolved target null.
    kind, status = _dec(flags=0, config_plus4=1, target_is_null=True, value="")
    assert kind == "ok" and status == (0, "")
    kind, (code, _) = _dec(flags=0, config_plus4=1, target_is_null=True,
                           value="x")
    assert kind == "error" and code == 4


def test_delegate_config_plus4_nonzero_target_present():
    kind, _ = _dec(flags=0, config_plus4=1, remaining_key="table_factory")
    assert kind == "configure_by_id"


def test_delegate_immutable_id_only_accepts_current_id():
    assert _dec(flags=0, config_plus4=1, name="field.id", value="bbt") == ("ok", (0, ""))
    assert _dec(flags=0, config_plus4=1, name="field.id", value="other")[0] == "error"


def test_delegate_immutable_unmatched_key_keeps_forwarder_boundary():
    assert _dec(flags=0, config_plus4=1, remaining_key="other", value="a=b")[0] == "forward_no_equals"
    assert _dec(flags=0, config_plus4=1, remaining_key="id", value="new")[0] == "configure_by_id"


def test_delegate_nested_prefix_accepts_longer_keys():
    assert _dec(remaining_key="bbt.setting.more", value="a=b")[0] == "set_via_equals"
    assert _dec(remaining_key="bb", value="a=b")[0] == "configure_slot10"
    assert _dec(name="field.id", value="")[0] == "configure_slot10"


def test_native_branch_bytes_pin_regression_contracts():
    binary = Path(__file__).resolve().parents[1] / "artifacts/node/115/hl-node"
    raw = binary.read_bytes()
    sites = {
        0x609a907: "0f857c020000",  # nested .id goes directly to slot10
        0x609aa1b: "84db0f8466010000",  # false starts_with goes to slot10
        0x609aab4: "4d85ed",  # immutable null test uses resolved r13 target
        0x609b09f: "0f840bfdffff",  # immutable id key joins id comparison
        0x61d1410: "85d2751c",  # nonzero memcmp returns false
        0x61d142b: "85db0f94c0",  # zero min-length minus prefix-length returns true
    }
    for address, value in sites.items():
        expected = bytes.fromhex(value)
        assert raw[address - 0x1000:address - 0x1000 + len(expected)] == expected


def test_native_width_exactness():
    import pytest as _pytest
    for make in (lambda: resolve_field({}, 0x1000, True, 0),
                 lambda: resolve_field({}, 0x1000, 0, 1.0),
                 lambda: resolve_field({}, True, 0, 0),
                 lambda: delegate_decision(
                     flags=True, config_plus4=1, name="a",
                     remaining_key="a", value="v", target_id="t"),
                 lambda: slot12_emit("", "id", ",", "x", True),
                 lambda: slot12_emit("", 123, ",", "x", 0),
                 lambda: slot12_emit(b"", "id", ",", "x", 0),
                 lambda: delegate_decision(
                     flags=0x100, config_plus4=1, name="id",
                     remaining_key=b"id", value="v", target_id="t"),
                 lambda: delegate_decision(
                     flags=0, config_plus4=1, name=b"a",
                     remaining_key="a", value="v", target_id="t"),
                 lambda: string_compare([105, 100], b"id"),
                 lambda: ends_with("a.id", [46, 105, 100])):
        with _pytest.raises(ValueError):
            make()
    # Wide flag/config spellings wrap at dword width.
    assert resolve_field({0x1000: 7}, 0x1000, 0,
                         (1 << 32) | 0x200) == 7
    # config+0x28 is a qword read: (1 << 32) | 1 is not 1, so the
    # long form still emits; a surrogate string refuses labelled.
    assert slot12_emit("", "id", ",", "x", (1 << 32) | 1) != "id"
    assert slot12_emit("", "id", ",", "x", 1) == "id"
    with _pytest.raises(ValueError):
        string_compare("\ud800", b"")


def test_exact_span_shapes_and_nested_options_refused():
    class SubStr(str):
        def encode(self, *args, **kwargs):
            return b"table_factory.id"

    class SubBytes(bytes):
        pass

    class SubBytearray(bytearray):
        pass

    for make in (lambda: ends_with(SubStr("x"), ".id"),
                 lambda: ends_with("x.id", SubStr(".id")),
                 lambda: string_compare(SubBytes(b"abc"), b"ab"),
                 lambda: string_compare(b"abc", SubBytearray(b"ab"))):
        with pytest.raises(ValueError):
            make()
    assert ends_with(memoryview(b"x.id"), ".id") is True
    # A strided view compacts to a ".id" suffix that exists
    # nowhere contiguous; a multi-dimensional view flattens
    # the same way. Both refuse instead of fabricating a hit,
    # while a contiguous view still spells its span.
    with pytest.raises(ValueError):
        ends_with(memoryview(b"x\x00.\x00i\x00d\x00")[::2], ".id")
    with pytest.raises(ValueError):
        string_compare(memoryview(b"a\x00b\x00")[::2], b"ab")
    with pytest.raises(ValueError):
        ends_with(memoryview(b"x.id\x00\x00\x00\x00").cast("B", [2, 4]), ".id")
    assert ends_with(memoryview(b"x.id"), memoryview(b".id")) is True
    # A falsy non-text nested spelling cannot take the bare arm
    # when the long emission is otherwise selected...
    for bad in (0, [], None, False):
        with pytest.raises(ValueError):
            slot12_emit("", "bbt", ";", bad, 0)
    # ...but stays unread where the binary never consults it.
    assert slot12_emit("", "bbt", ";", 0, 1) == "bbt"
    assert slot12_emit("", "", ";", 0, 0) == ""
    assert slot12_emit("", "bbt", ";", "", 0) == "bbt"


def test_resolve_field_store_exact_shape():
    class LyingStore(dict):
        def __getitem__(self, key):
            return "fabricated"

    class SubInt(int):
        pass

    # Non-exact store shapes refuse on the deref arm instead of
    # fabricating/spelling the target pointer.
    for bad_store, base in ((LyingStore(), 0x1000), (["a", "b"], 1),
                            ("ab", 1), (b"ab", 1)):
        with pytest.raises(ValueError):
            resolve_field(bad_store, base, 0, 0x200)
    # Bool/float/int-subclass keys hash-equal the qword address
    # without being the stored slot: missing-slot KeyError.
    for bad_key, base in ((4096.0, 0x1000), (True, 1),
                          (SubInt(0x1000), 0x1000)):
        with pytest.raises(KeyError):
            resolve_field({bad_key: "spelled"}, base, 0, 0x200)
    # Exact store/key behaviour is unchanged, and the store stays
    # unread on the non-deref and null-base arms.
    assert resolve_field({0x1008: "target-obj"}, 0x1000, 8, 0x200) == "target-obj"
    assert resolve_field({0x1008: None}, 0x1000, 8, 0x200) is None
    assert resolve_field(LyingStore(), 0x1000, 8, 0) == 0x1008
    assert resolve_field(LyingStore(), None, 8, 0x200) is None
