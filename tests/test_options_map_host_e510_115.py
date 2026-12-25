"""Tests for the node #115 options-map host model (0x609e510)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from options_map_host_e510_115 import (
    EMPTY_PATH,
    GATE_FAIL,
    INVALID_ARGUMENT,
    NULL_OBJECT,
    OK,
    PROCEED,
    SharedPtr,
    base_predicate,
    configure_host,
    copy_config,
    id_configure_helper,
    merge_maps,
    merge_maps_hash_path,
    name_gate,
    parse_kv_text,
    release_helper,
)

DEFAULT = "<default-name>"
OPTS = {"flag_u32": 1, "flag_u8": 0, "delimiter": "; ",
        "sanity": 255, "readahead": 524288}


def obj(**kw):
    base = {"id": "myid", "name": "MyOptions", "nickname": None,
            "slot16_override": None}
    base.update(kw)
    return base


def serialize_ok(opts_copy):
    assert opts_copy["delimiter"] == ";"
    return OK, "a=1;b=2"


def serialize_fail(opts_copy):
    return INVALID_ARGUMENT, ""


def test_empty_name_clears_map():
    # Empty name: out_name erased, caller map cleared, kOk.
    status, out, m, note = configure_host(
        "", OPTS, obj(), {"a": "1"}, DEFAULT, serialize_ok, parse_kv_text)
    assert (status, out, m, note) == (OK, "", {}, EMPTY_PATH)


def test_default_name_is_empty():
    # A name equal to the .bss default is treated as empty.
    status, out, m, note = configure_host(
        DEFAULT, OPTS, obj(), {"a": "1"}, DEFAULT,
        serialize_ok, parse_kv_text)
    assert (status, out, m, note) == (OK, "", {}, EMPTY_PATH)


def test_null_object_uses_empty_id():
    # Null object: the helper runs with an empty id string.
    status, out, m, note = configure_host(
        "opt", OPTS, None, {"a": "1"}, DEFAULT,
        serialize_ok, parse_kv_text)
    assert status == OK and note == NULL_OBJECT
    # "opt" has no '=': out_name = the input itself.
    assert out == "opt"


def test_helper_plain_name_resolves_to_itself():
    status, out, m = id_configure_helper("opt", "myid", {}, DEFAULT)
    assert (status, out, m) == (OK, "opt", {})


def test_helper_empty_input_gives_id():
    status, out, m = id_configure_helper("", "myid", {"k": "v"}, DEFAULT)
    assert (status, out) == (OK, "myid")
    assert m == {"k": "v"}


def test_helper_map_with_id_key():
    # Parses into the caller map, 'id' erased, others survive.
    status, out, m = id_configure_helper(
        "id=other;x=1", "myid", {"pre": "0"}, DEFAULT)
    assert status == OK and out == "other"
    assert m == {"pre": "0", "x": "1"}


def test_helper_map_no_id_keeps_id_and_entries():
    status, out, m = id_configure_helper(
        "x=1;y=2", "myid", {}, DEFAULT)
    assert status == OK and out == "myid"
    assert m == {"x": "1", "y": "2"}


def test_helper_map_no_id_empty_id_clears():
    status, out, m = id_configure_helper("x=1", "", {"pre": "0"}, DEFAULT)
    assert (status, out, m) == (OK, "x=1", {})


def test_helper_parse_failure_clears():
    status, out, m = id_configure_helper("x;y=2", "myid", {"pre": "0"}, DEFAULT)
    assert (status, out, m) == (OK, "x;y=2", {})


def test_helper_id_value_is_default_truncates():
    status, out, m = id_configure_helper(
        "id=" + DEFAULT + ";x=1", "myid", {}, DEFAULT)
    assert (status, out) == (OK, "")
    assert m == {"x": "1"}


def test_base_predicate():
    assert base_predicate("", "MyOptions", None) is False
    assert base_predicate("MyOptions", "MyOptions", None) is True
    assert base_predicate("Nick", "MyOptions", "Nick") is True
    assert base_predicate("Other", "MyOptions", "Nick") is False
    assert base_predicate("Nick", "MyOptions", None) is False


def test_name_gate_base_path():
    assert name_gate("MyOptions", "MyOptions", None) is True
    assert name_gate("Nick", "MyOptions", "Nick") is True
    assert name_gate("Other", "MyOptions", "Nick") is False
    assert name_gate("", "MyOptions", None) is False
    # A null NickName() can only fail the gate, never pass it.
    assert name_gate("Nick", "MyOptions", None) is False


def test_gate_reads_names_and_override_exactly():
    # Exact names/override still decide as before.
    assert name_gate("Nick", "MyOptions", "Nick", None) is True
    assert name_gate("Other", "MyOptions", None, True) is True
    # A str subclass can spell a name it does not hold, and a
    # truthy non-bool must not decide the gate.
    class LyingStr(str):
        pass

    for call in (lambda: base_predicate(LyingStr("MyOptions"), "MyOptions", None),
                 lambda: base_predicate("MyOptions", LyingStr("MyOptions"), None),
                 lambda: base_predicate("Nick", "MyOptions", LyingStr("Nick")),
                 lambda: name_gate(LyingStr("MyOptions"), "MyOptions", None),
                 lambda: name_gate("Other", "MyOptions", None, 1),
                 lambda: name_gate("Other", "MyOptions", None, "yes")):
        try:
            call()
        except ValueError:
            pass
        else:
            raise AssertionError("gate spelling accepted")


def test_name_gate_override():
    # An overriding slot 16 decides by itself.
    assert name_gate("Other", "MyOptions", None, True) is True
    assert name_gate("MyOptions", "MyOptions", None, False) is False


def test_gate_failure_is_silent():
    # Gate failure: kOk, the map is untouched, nothing serializes.
    seen = []
    status, out, m, note = configure_host(
        "Other", OPTS, obj(), {"a": "1"}, DEFAULT,
        lambda o: seen.append(o) or (OK, "a=1"), parse_kv_text)
    assert (status, out, m, note) == (OK, "Other", {"a": "1"}, GATE_FAIL)
    assert seen == []


def test_delimiter_forced_to_semicolon():
    copied = copy_config(OPTS)
    assert copied["delimiter"] == ";"
    assert copied["sanity"] == 255 and copied["readahead"] == 524288


def test_serialize_error_returns_ok_and_skips_merge():
    # 0x609e80f..0x609e82b -> 0x609e93e -> 0x609ea03: stack temp Status at
    # 0x70(%rsp) is discarded; caller sret (%rbx) stays kOk from 0x609e637.
    status, out, m, note = configure_host(
        "MyOptions", OPTS, obj(), {"a": "1"}, DEFAULT,
        serialize_fail, parse_kv_text)
    assert status == OK and note == "serialize error"
    assert m == {"a": "1"}


def test_parse_error_returns_ok_and_skips_merge():
    # 0x609e896..0x609e8b2 -> 0x609e934 -> 0x609ea03: stack temp Status at
    # 0x60(%rsp) is discarded; caller sret (%rbx) stays kOk from 0x609e637.
    def bad_parse(text):
        return INVALID_ARGUMENT, {}, "Mismatched key value pair, '=' expected"
    status, out, m, note = configure_host(
        "MyOptions", OPTS, obj(), {"a": "1"}, DEFAULT,
        serialize_ok, bad_parse)
    assert status == OK and note == "parse error"
    assert m == {"a": "1"}


def test_merge_insert_if_absent():
    merged, inserted = merge_maps({"a": "old", "c": "3"}, {"a": "new", "b": "2"})
    assert merged == {"a": "old", "c": "3", "b": "2"}
    assert inserted == ["b"]


def test_merge_paths_agree():
    caller = {f"k{i}": str(i) for i in range(25)}
    parsed = {"k0": "new", "fresh": "1"}
    assert merge_maps(caller, parsed) == merge_maps_hash_path(caller, parsed)


def test_parse_duplicate_key_last_wins():
    status, entries, _ = parse_kv_text("a=1;a=2")
    assert (status, entries) == (OK, {"a": "2"})


def test_parse_errors():
    assert parse_kv_text("abc")[0] == INVALID_ARGUMENT
    assert parse_kv_text("abc")[2] == "Mismatched key value pair, '=' expected"
    assert parse_kv_text("a;b=2")[2] == "Unexpected char in key"
    assert parse_kv_text(";a=1")[2] == "Unexpected char in key"
    assert parse_kv_text("=1")[2] == "Empty key found"
    assert parse_kv_text("{a=1;b=2}")[1] == {"a": "1", "b": "2"}


def test_shared_ptr_release_paths():
    # Combined use=1, weak=1: inline dispose + destroy.
    sp_one = SharedPtr(1, 1)
    assert sp_one.release_after_copy(False) == ["dispose", "destroy"]
    # 0x609ef4f: movq $0x0, 0x8(%rbp) zeroes both counts on the (1,1) fast path.
    assert (sp_one.use_count, sp_one.weak_count) == (0, 0)
    # Plain decrement to zero: the release helper runs.
    assert SharedPtr(1, 2).release_after_copy(False) == ["release-helper"]
    # Plain decrement staying above zero: nothing happens.
    assert SharedPtr(3, 1).release_after_copy(False) == []
    # The release helper itself: dispose, weak--, destroy at zero.
    assert release_helper(SharedPtr(0, 1)) == ["dispose", "destroy"]
    assert release_helper(SharedPtr(0, 2)) == ["dispose"]


def test_end_to_end_proceed():
    # name == the object's Name(): serialize, parse, merge.
    status, out, m, note = configure_host(
        "MyOptions", OPTS, obj(), {"a": "old"}, DEFAULT,
        serialize_ok, parse_kv_text)
    assert (status, out, note) == (OK, "MyOptions", PROCEED)
    assert m == {"a": "old", "b": "2"}


def test_end_to_end_id_prefixed_name():
    # "id=MyOptions" resolves out_name to the object's name, then proceeds.
    status, out, m, note = configure_host(
        "id=MyOptions", OPTS, obj(), {}, DEFAULT,
        serialize_ok, parse_kv_text)
    assert (status, out, note) == (OK, "MyOptions", PROCEED)
    assert m == {"a": "1", "b": "2"}


def test_wide_weak_count_reads_as_dword_one():
    ptr = SharedPtr(1, 2 ** 32 + 1)
    assert ptr.weak_count == 1
    assert ptr.combined() == 0x100000001
    assert ptr.release_after_copy(False) == ["dispose", "destroy"]


def test_wide_use_count_decrements_to_zero():
    ptr = SharedPtr(2 ** 32 + 1, 2)
    assert ptr.release_after_copy(False) == ["release-helper"]
    assert ptr.use_count == 0


def test_release_helper_wide_weak_count_destroys():
    ptr = SharedPtr(0, 2 ** 32 + 1)
    assert release_helper(ptr) == ["dispose", "destroy"]
    assert ptr.weak_count == 0


def test_bool_counts_raise_and_decrement_wraps():
    for bad in ((True, 1), (1, True)):
        try:
            SharedPtr(*bad)
        except ValueError:
            pass
        else:
            raise AssertionError("bool shared_ptr count accepted")
    ptr = SharedPtr(0, 1)
    assert ptr.release_after_copy(False) == []
    assert ptr.use_count == 0xFFFFFFFF


def test_whitespace_key_after_separator_is_kept():
    # The trim 0x61d11f0 keeps the last character of whitespace.
    for text, key in (("a=1; =2", " "), ("a=1;\t=2", "\t"), ("{a=1; =2}", " ")):
        assert parse_kv_text(text) == (OK, {"a": "1", key: "2"}, ""), text
    assert parse_kv_text("a=1;=2") == (INVALID_ARGUMENT, {}, "Empty key found")


def test_braced_value_keeps_its_separators():
    assert parse_kv_text("a={x=1;y=2};b=3") == (OK, {"a": "x=1;y=2", "b": "3"}, "")
    assert parse_kv_text("a={x")[2] == "Mismatched curly braces for nested options"
    assert parse_kv_text("a={x}y")[2] == "Unexpected chars after nested options"


def test_exact_obj_key_set():
    # Extra/non-string keys and a dict subclass refuse before the
    # id helper runs; the empty-name arm never reads the object.
    class LyingDict(dict):
        pass

    for bad in (obj(extra=1), LyingDict(obj()), {**obj(), 1: 2}):
        try:
            configure_host("x", OPTS, bad, {}, DEFAULT,
                           serialize_ok, parse_kv_text)
        except ValueError:
            pass
        else:
            raise AssertionError("obj undocumented key accepted")
    assert configure_host("", OPTS, obj(extra=1), {"a": "1"}, DEFAULT,
                          serialize_ok, parse_kv_text) == (
        OK, "", {}, EMPTY_PATH)


def test_merge_refuses_non_exact_string_maps():
    # Both native maps are std::map<std::string, std::string>: a
    # dict subclass spelling phantom items() and non-string
    # keys/values must refuse on both merge paths.
    class LyingDict(dict):
        def items(self):
            return [("phantom", "x")]

    for fn in (merge_maps, merge_maps_hash_path):
        for caller, parsed in (
                ({"a": "1"}, LyingDict()),
                (LyingDict(), {"b": "2"}),
                ({"a": "1"}, {1: "2"}),
                ({"a": "1"}, {"b": True}),
                ({True: "1"}, {"b": "2"})):
            try:
                fn(caller, parsed)
            except ValueError:
                pass
            else:
                raise AssertionError("non-exact string map accepted")
    assert merge_maps({"a": "old"}, {"a": "new", "b": "2"}) == (
        {"a": "old", "b": "2"}, ["b"])


def test_name_gate_and_base_predicate_cstr_nul_semantics():
    # 0x5d2e79f/0x5d2e7c5 and 0x609e675/0x609e6a8 measure Name()/NickName()
    # with strlen@plt (C-string stopping at NUL) while out_name is std::string.
    assert base_predicate("MyOptions", "MyOptions\x00trailing", None) is True
    assert base_predicate("MyOptions\x00trailing", "MyOptions\x00trailing", None) is False
    assert base_predicate("Nick", "Other", "Nick\x00tail") is True
    assert base_predicate("Nick\x00tail", "Other", "Nick\x00tail") is False
    assert name_gate("MyOptions", "MyOptions\x00trailing", None) is True
    assert name_gate("MyOptions\x00trailing", "MyOptions\x00trailing", None) is False
    assert name_gate("Nick", "Other", "Nick\x00tail") is True
    assert name_gate("Nick\x00tail", "Other", "Nick\x00tail") is False


def test_configure_host_status_checks_low_byte():
    # 0x609e819/0x609e828 (serialize) and 0x609e8a0/0x609e8af (parse)
    # read the Status code byte with movzbl + test %bpl, %bpl.
    status, out, m, note = configure_host(
        "MyOptions", OPTS, obj(), {"a": "old"}, DEFAULT,
        lambda o: (0x100, "a=1;b=2"),
        lambda text: (0x100, {"a": "1", "b": "2"}, ""))
    assert (status, out, m, note) == (OK, "MyOptions", {"a": "old", "b": "2"}, PROCEED)


def test_shared_ptr_live_dword_reads_after_mutation():
    # 0x609e96e, 0x609e999, 0x5d3508a read 32-bit dword counts live.
    sp = SharedPtr(2, 2)
    sp.use_count = (1 << 32) + 1
    sp.weak_count = (1 << 32) + 1
    assert sp.combined() == 0x100000001
    assert sp.release_after_copy(False) == ["dispose", "destroy"]
    assert (sp.use_count, sp.weak_count) == (0, 0)

    sp2 = SharedPtr(2, 2)
    sp2.use_count = (1 << 32) + 1
    assert sp2.release_after_copy(False) == ["release-helper"]
    assert sp2.use_count == 0

    sp3 = SharedPtr(0, 2)
    sp3.weak_count = (1 << 32) + 1
    assert release_helper(sp3) == ["dispose", "destroy"]
    assert sp3.weak_count == 0


def test_status_byte_exactness_0x609e637_0x609e819_0x609e8a0():
    import options_map_host_e510_115 as mod
    obj = {"id": "id1", "name": "Obj", "nickname": None}
    # Bool/float status codes must raise ValueError instead of aliasing OK/TypeError.
    for bad in (False, True, 0.0, "0"):
        for fn in (
            lambda b=bad: mod.configure_host("Obj", {}, obj, {}, "", lambda _o: (b, ""), lambda _t: (0, {}, "")),
            lambda b=bad: mod.configure_host("Obj", {}, obj, {}, "", lambda _o: (0, ""), lambda _t: (b, {}, "")),
        ):
            try:
                fn()
            except ValueError:
                pass
            else:
                raise AssertionError(f"expected ValueError for status {bad!r}")
    # parse_kv_text and id_configure_helper check low Status byte (0x100 == OK).
    orig_parse = mod.parse
    try:
        mod.parse = lambda _t: (0x100, "", {"id": "Obj", "k": "v"})
        c, ent, _m = mod.parse_kv_text("id=Obj;k=v")
        assert c == 0x100 and ent == {"id": "Obj", "k": "v"}
        st, out_n, cmap = mod.id_configure_helper("id=Obj;k=v", "fallback", {})
        assert st == 0 and out_n == "Obj" and cmap == {"k": "v"}
    finally:
        mod.parse = orig_parse


test_status_byte_exactness_0x609e637_0x609e819_0x609e8a0()


def test_zero_pointer_qwords():
    import options_map_host_e510_115 as mod
    for z in (0, 1 << 64):
        # 0x609e55e: null obj pointer qword routes to NULL_OBJECT
        st, out_n, cmap, note = mod.configure_host(
            "foo", {"delimiter": ","}, z, {}, "",
            lambda o: (mod.OK, ""), lambda t: (mod.OK, {}, ""))
        assert (st, out_n, cmap, note) == (mod.OK, "foo", {}, mod.NULL_OBJECT)
        # 0x5d2e7b9 / 0x609e693: null nickname pointer qword does not match
        assert mod.base_predicate("other", "Obj", z) is False
        assert mod.base_predicate("Obj", "Obj", z) is True
        assert mod.name_gate("other", "Obj", z) is False
        assert mod.name_gate("Obj", "Obj", z) is True
    # bool False must not alias a null pointer qword
    for fn in (
        lambda: mod.configure_host("foo", {}, False, {}, "", lambda o: (0, ""), lambda t: (0, {}, "")),
        lambda: mod.base_predicate("other", "Obj", False),
        lambda: mod.name_gate("other", "Obj", False),
    ):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("bool False must be refused")


test_zero_pointer_qwords()
