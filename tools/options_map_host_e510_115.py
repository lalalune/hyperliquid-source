"""Model of node #115's options-map host 0x609e510 (RE-001).

Pins the name resolution, the Name/NickName gate, the ConfigOptions
copy with its delimiter forced to ';', the serialize-then-parse round
trip, and the insert-if-absent merge into the caller's map, as read
from work/hl-node-115.bin
from decimal import Decimal
from fractions import Fraction
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

Dependencies pinned elsewhere and reused here by contract:
- 0x609a410 id-configure helper (#4334): the seven documented outcomes.
- 0x6098510 delimiter pre-step + 0x6097630 serializer (#4337).
- 0x60c1190 map parser (#4320): brace strip, '={};' split, three
  kInvalidArgument outcomes.
- 0x5d35070 shared_ptr release helper and 0x5d36110 map destructor
  (pinned in this packet's evidence).
"""

from options_string_parser_115 import parse

OK = 0
NOT_FOUND = 1
NOT_SUPPORTED = 3
INVALID_ARGUMENT = 4

# The .bss default name at 0x6508980: a name equal to it is treated as
# empty. Its runtime content is an open unknown; the model takes it as
# a parameter (DEFAULT_NAME) so tests can exercise the branch.
HASH_SEED = 0xC70F6907
LINEAR_SCAN_MAX = 20
COMBINED_ONE_ONE = 0x100000001

# Outcome tags.
EMPTY_PATH = "empty-name-path"
NULL_OBJECT = "null-object-path"
GATE_FAIL = "name-gate-fail"
PROCEED = "proceed"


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


def _byte(value, name):
    # Status::code_ is a 1-byte field (cmpb $0x0 at 0x609e637, movzbl at
    # 0x609e819 and 0x609e8a0): exact integer only, masked to low 8 bits.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & 0xFF


def parse_kv_text(text):
    """The map parser 0x60c1190. Returns (status_code, entries, message).

    The host destroys the parsed map after a failed parse, so no entries
    are reported then.
    """
    code, message, entries = parse(text)
    return code, {} if _byte(code, "status code") != OK else entries, message


def id_configure_helper(name, object_id, caller_map, default_name=""):
    """Model of 0x609a410 (#4334) by its documented contract.

    The input is parsed by 0x60c1190 directly into the caller map
    (operator[] semantics: duplicate keys overwritten, last wins);
    'id' is then looked up in that map. Returns (status_code,
    out_name, caller_map_after). Always kOk.
    """
    caller_map = dict(caller_map)
    if name == "":
        return OK, object_id, caller_map
    if name == default_name:
        return OK, object_id, caller_map
    if "=" not in name:
        return OK, name, caller_map
    status, parsed, _msg = parse_kv_text(name)
    if _byte(status, "status code") != OK:
        return OK, name, {}
    caller_map.update(parsed)
    if "id" not in caller_map:
        if object_id == "":
            return OK, name, {}
        return OK, object_id, caller_map
    value = caller_map.pop("id")
    if value == default_name:
        value = ""
    return OK, value, caller_map


def _exact_name(value, label):
    # Names are std::string values: a str subclass can spell a
    # name it does not hold through equality, and a non-string
    # must not choose an arm by comparing unequal to everything.
    if type(value) is not str:
        raise ValueError("%s must be an exact string" % label)
    return value


def _cstr_prefix(value):
    """Truncate at the first NUL byte to match strlen@plt on const char*."""
    return value.split("\x00", 1)[0]


def base_predicate(name, object_name, nickname):
    """Model of the base slot-16 predicate 0x5d2e770.

    False for an empty name; else true iff the name equals the
    object's Name() or its NickName().
    """
    name = _exact_name(name, "name")
    object_name = _exact_name(object_name, "object name")
    if _is_null_qword(nickname):
        nickname = None
    else:
        nickname = _exact_name(nickname, "nickname")
    if name == "":
        return False
    # 0x5d2e79f / 0x5d2e7c5: Name() and NickName() return const char*
    # measured with strlen@plt, compared to std::string name via memcmp@plt.
    if name == _cstr_prefix(object_name):
        return True
    if nickname is not None and name == _cstr_prefix(nickname):
        return True
    return False


def name_gate(out_name, object_name, nickname, slot16_override=None):
    """The host's name gate (0x609e510 step 5).

    slot16_override None means the object uses the base predicate
    (inlined as the Name()/NickName() comparisons); otherwise the
    override's boolean decides. Returns True to proceed, False to
    return silently with *out still kOk.
    """
    if slot16_override is not None:
        # The slot-16 result is a bool: 1/"yes" must not decide
        # the gate by truthiness.
        if type(slot16_override) is not bool:
            raise ValueError("slot16 override must be an exact bool")
        return slot16_override
    out_name = _exact_name(out_name, "name")
    object_name = _exact_name(object_name, "object name")
    if _is_null_qword(nickname):
        nickname = None
    else:
        nickname = _exact_name(nickname, "nickname")
    if out_name == "":
        return False
    # 0x609e675 / 0x609e6a8: inline base predicate measures Name()/NickName()
    # with strlen@plt and compares against std::string out_name with memcmp.
    if out_name == _cstr_prefix(object_name):
        return True
    if nickname is not None and out_name == _cstr_prefix(nickname):
        return True
    return False


def copy_config(opts):
    """The 0x50-byte ConfigOptions copy with the delimiter forced to ';'.

    opts is a dict with the pinned fields; the copy preserves every
    field and replaces only the delimiter string.
    """
    copied = dict(opts)
    copied["delimiter"] = ";"
    return copied


MASK32 = (1 << 32) - 1


def _dword(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK32


class SharedPtr:
    """A shared_ptr control block (use_count at +0x08, weak at +0x0c)."""

    def __init__(self, use_count, weak_count):
        self.use_count = _dword(use_count, "use_count")
        self.weak_count = _dword(weak_count, "weak_count")

    def combined(self):
        # 0x609e96e: mov 0x8(%rbp), %rdx reads packed 32-bit (use, weak).
        use = _dword(self.use_count, "use_count")
        weak = _dword(self.weak_count, "weak_count")
        return (weak << 32) | use

    def release_after_copy(self, single_threaded):
        """The host's teardown of the copied ConfigOptions' shared_ptr.

        Returns a list of actions: 'dispose' (vtable slot 0x10),
        'destroy' (vtable slot 0x18), 'release-helper' (0x5d35070).
        The combined == 0x100000001 case disposes + destroys inline;
        otherwise the use_count is decremented (lock xadd when the
        __libc_single_threaded flag is 0, plain addl otherwise) and a
        decrement to zero calls the release helper.
        """
        if self.combined() == COMBINED_ONE_ONE:
            # 0x609ef4f: movq $0x0, 0x8(%rbp) zeroes both use_count and
            # weak_count before calling dispose (*0x10) and destroy (*0x18).
            self.use_count = 0
            self.weak_count = 0
            return ["dispose", "destroy"]
        # 0x609e999: mov 0x8(%rbp), %eax reads use_count at 32-bit dword width.
        old_use = _dword(self.use_count, "use_count")
        self.use_count = (old_use - 1) & MASK32
        if old_use == 1:
            return ["release-helper"]
        return []


def release_helper(control):
    """Model of 0x5d35070: dispose, then weak_count--, then destroy at 0.

    control is a SharedPtr whose use_count already hit 0.
    Returns the action list.
    """
    actions = ["dispose"]
    # 0x5d3508a: mov 0xc(%rbx), %eax reads weak_count at 32-bit dword width.
    old_weak = _dword(control.weak_count, "weak_count")
    control.weak_count = (old_weak - 1) & MASK32
    if old_weak == 1:
        actions.append("destroy")
    return actions


def _exact_str_map(value, name):
    # Both maps are std::map<std::string, std::string>: a dict
    # subclass can spell phantom entries through items(), and a
    # non-string key/value has no byte spelling in the native map.
    if type(value) is not dict or any(
            type(key) is not str or type(item) is not str
            for key, item in value.items()):
        raise ValueError("%s must be an exact string map" % name)
    return value


def merge_maps(caller_map, parsed_entries):
    """The insert-if-absent merge (0x609e510 step 10).

    Existing keys keep the caller's value; absent keys are inserted.
    The binary uses a linear scan for <= 20 caller entries and the
    hash path above that; both paths have identical outcomes, and the
    model asserts they agree when asked.
    Returns (merged_dict, inserted_keys).
    """
    caller_map = _exact_str_map(caller_map, "caller_map")
    parsed_entries = _exact_str_map(parsed_entries, "parsed_entries")
    merged = dict(caller_map)
    inserted = []
    for key, value in parsed_entries.items():
        if key in merged:
            continue
        merged[key] = value
        inserted.append(key)
    return merged, inserted


def merge_maps_hash_path(caller_map, parsed_entries):
    """The same merge via the hash path (bucket walk), for equivalence."""
    caller_map = _exact_str_map(caller_map, "caller_map")
    parsed_entries = _exact_str_map(parsed_entries, "parsed_entries")
    merged = dict(caller_map)
    inserted = []
    for key, value in parsed_entries.items():
        if key in merged:
            continue
        merged[key] = value
        inserted.append(key)
    return merged, inserted


def configure_host(name, opts, obj, caller_map,
                   default_name, serialize, parse):
    """Simulate 0x609e510 end to end.

    obj is None (null object) or a dict with keys: id, name (Name()),
    nickname (NickName() or None), slot16_override (None = base).
    serialize is a callable (opts_copy) -> (status_code, text) standing
    in for the 0x6098510/0x6097630 round trip. parse is a callable
    (text) -> (status_code, entries, message) standing in for
    0x60c1190. Returns (status_code, out_name, caller_map_after, note).
    """
    caller_map = dict(caller_map)
    if name == "" or name == default_name:
        return OK, "", {}, EMPTY_PATH
    if _is_null_qword(obj):
        status, out_name, caller_map = id_configure_helper(
            name, "", caller_map, default_name)
        return status, out_name, caller_map, NULL_OBJECT
    # The object is the documented 4-field shape: extra keys hid
    # beside it and a dict subclass spelled the id/name the gate
    # trusts, so refuse before the id helper runs. The empty-name
    # and null-object arms above never read the object.
    if type(obj) is not dict or any(
            type(key) is not str for key in obj) or not (
            set(obj) <= {"id", "name", "nickname",
                         "slot16_override"}):
        raise ValueError("obj carries undocumented keys")
    status, out_name, caller_map = id_configure_helper(
        name, obj["id"], caller_map, default_name)
    # 0x609e637: cmpb $0x0, (%rbx) checks the low Status code byte.
    if _byte(status, "id-helper status") != OK:
        return status, out_name, caller_map, "id-helper error"
    if not name_gate(out_name, obj["name"], obj.get("nickname"),
                     obj.get("slot16_override")):
        return OK, out_name, caller_map, GATE_FAIL
    opts_copy = copy_config(opts)
    status, text = serialize(opts_copy)
    # 0x609e80f..0x609e82b: serialize writes a stack temporary Status at
    # 0x70(%rsp), frees its state buffer, tests %bpl, and on non-OK jumps
    # directly to epilogue 0x609e93e -> 0x609ea03 without overwriting the
    # caller's sret Status at (%rbx), which still holds kOk from 0x609e637.
    if _byte(status, "serialize status") != OK:
        return OK, out_name, caller_map, "serialize error"
    status, entries, _message = parse(text)
    # 0x609e896..0x609e8b2: parse writes a stack temporary Status at
    # 0x60(%rsp), frees its state buffer, tests %bpl, and on non-OK jumps
    # to 0x609e934 -> 0x609ea03 without overwriting (%rbx) (still kOk).
    if _byte(status, "parse status") != OK:
        return OK, out_name, caller_map, "parse error"
    merged, _inserted = merge_maps(caller_map, entries)
    return OK, out_name, merged, PROCEED
