"""Model of the node #115 id-configure helper 0x609a410, the slot-9 entry
0x6097150/0x6097110, and their shared vtable slot 9 (0x609d0e0).

Grounding: research/work-items/RE-001-id-configure-helpers-115/ (node #115,
artifact sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
The map parser 0x60c1190 is modelled only by its outcome (parsed entries or
failure); its own three kInvalidArgument outcomes were pinned in #4320.
"""
def _get_strict(value, key, *args):
    """mapping .get(key[, default]) refusing an empty computed key.

    A computed key that silently collapsed to "" (a missing field
    name, a stripped config entry, an empty marker) never fails:
    {"a": 1}.get("") returns None and {"a": 1}.get("", 0) returns
    the default, indistinguishable from a legitimately absent key,
    so the defect surfaces far downstream as a missing value
    instead of where the key was produced. Reject an empty
    str/bytes key; every other call (non-empty key, non-text keys
    such as int/None/tuple, and the optional default) delegates
    unchanged.
    """
    if isinstance(key, (str, bytes)) and not key:
        raise ValueError(
            "get key is empty; refusing silent default lookup on %r"
            % (value,))
    return value.get(key, *args)




def _require_fields(*names):
    for name in names:
        if name not in globals():
            raise ValueError("state is missing field %r" % name)

BSS_STRING_ADDR = 0x6508980  # .bss std::string; runtime content not pinned
DELIMITER = "; "
NULL_OBJECT_MESSAGE = "Cannot configure null object "
NULL_OBJECT_CODE = 4  # kInvalidArgument
SLOT9_ADDR = 0x609D0E0
SLOT9_VTABLE_OFFSET = 0x48  # slot 9
FIND_LINEAR_MAX_ELEMENTS = 20  # 0x609a1b0: linear scan at/below this count
FIND_HASH_SEED = 0xC70F6907
MAP_NODE_SIZE = 0x50
MAP_SIZE = 0x38  # 56 bytes: unordered_map<string, string>

# unordered_map node layout (libstdc++ _Hash_node<string, string> pair).
NODE_NEXT = 0x00
NODE_KEY_PTR = 0x08
NODE_KEY_SIZE = 0x10
NODE_KEY_SSO = 0x18
NODE_VALUE_PTR = 0x28
NODE_VALUE_SIZE = 0x30
NODE_VALUE_SSO = 0x38
NODE_HASH = 0x48

# unordered_map layout (libstdc++ _Hashtable).
MAP_BUCKETS = 0x00
MAP_BUCKET_COUNT = 0x08
MAP_BEFORE_BEGIN = 0x10
MAP_ELEMENT_COUNT = 0x18
MAP_MAX_LOAD_FACTOR = 0x20
MAP_NEXT_RESIZE = 0x28
MAP_SINGLE_BUCKET = 0x30
MASK64 = (1 << 64) - 1


def _qword(value, name):
    _require_fields('MASK64')
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


def _byte(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & 0xFF


def _exact_str(value, name):
    if type(value) is not str:
        raise ValueError("%s must be an exact string" % name)
    return value


def _exact_bool(value, name):
    # Truthiness spellings ("false", 1, []) must not take the
    # arm the pinned flag/byte reads select.
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % name)
    return value


def _exact_entries(value, name="entries"):
    """The parser's map: an exact dict of exact string pairs.

    dict(parsed) alone spells the map from a list of pairs, and
    a lying dict subclass or non-string keys/values feed the
    id extraction and the surviving map unchecked.
    """
    _require_fields('_exact_str')
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    for key, item in value.items():
        _exact_str(key, "entry key")
        _exact_str(item, "entry value")
    return value


def _status_code(value):
    # The native Status code is a single byte (kOk=0,
    # kInvalidArgument=4): a wider or negative spelling such
    # as 256 or -1 has no native code byte and must not be
    # carried as a distinct non-ok status.
    if type(value) is not int or not 0 <= value <= 0xFF:
        raise ValueError("status code must be an exact byte")
    return value


class Status:
    """Minimal RocksDB Status: code 0 is kOk."""

    def __init__(self, code=0, message=""):
        _require_fields('_exact_str', '_status_code')
        self.code = _status_code(code)
        self.message = _exact_str(message, "status message")

    def is_ok(self):
        _require_fields('_status_code')
        return _status_code(self.code) == 0


def resolve_id_name(input_str, id_str, bss_str, parse_ok, parsed):
    """Model of 0x609a410.

    Args:
        input_str: the value string being configured.
        id_str: the target's GetId() output.
        bss_str: the runtime .bss string at 0x6508980 (content unpinned;
            pass the observed value when testing).
        parse_ok: whether the map parser 0x60c1190 succeeded on input_str.
        parsed: the map entries the parser produced (dict), or None when
            parsing was not attempted / failed.

    Returns (out_name, surviving_entries_or_None, status).
    surviving_entries is the map content the caller still sees afterwards:
    None means the map was cleared, a dict means it survives.
    """
    _require_fields('Status', '_exact_bool', '_exact_entries', '_exact_str')
    status = Status(0)
    # Each input is validated at its pinned read point: the
    # .bss string is unread for empty input, id_str unread on
    # the no-equals arm, parse_ok unread until an equals sign
    # is present, and parsed unread on the parse-failure arm
    # (the map is cleared there). A parsed map that survives
    # is returned, so it is read -- and checked -- on the
    # early arms.
    input_str = _exact_str(input_str, "input_str")
    if input_str == "":
        surviving = None if parsed is None else _exact_entries(parsed, "parsed")
        return _exact_str(id_str, "id_str"), surviving, status
    bss_str = _exact_str(bss_str, "bss_str")
    if input_str == bss_str:
        surviving = None if parsed is None else _exact_entries(parsed, "parsed")
        return _exact_str(id_str, "id_str"), surviving, status
    if "=" not in input_str:
        surviving = None if parsed is None else _exact_entries(parsed, "parsed")
        return input_str, surviving, status
    if not _exact_bool(parse_ok, "parse_ok"):
        # Parse failure is discarded: name falls back to the input, the
        # map is cleared, and out is reset to kOk.
        return input_str, None, status
    entries = dict(_exact_entries(parsed, "parsed"))
    if "id" in entries:
        out_name = entries.pop("id")
        if out_name == bss_str:
            out_name = ""
        return out_name, entries, status
    if _exact_str(id_str, "id_str") != "":
        return id_str, entries, status
    return input_str, None, status


def slot9_path(map_empty, config_byte0, config_byte3, apply_status_ok, s0_nonempty):
    """Model of the slot-9 (0x609d0e0) branch structure.

    Returns the ordered list of actions taken: a subset of
    'return_kok', 'call_slot5', 'delimiter_prestep', 'call_prestep_6098510',
    'call_apply_609c8c0', 'call_setter_6099e70'.
    """
    _require_fields('_byte', '_exact_bool')
    actions = []
    # The branch flags are exact bools at their read points:
    # config byte 0 stays unread on the empty-map arm, and
    # apply_status_ok/s0_nonempty stay unread on the arms that
    # return before consulting them, as pinned.
    if _exact_bool(map_empty, "map_empty"):
        config_byte3 = _byte(config_byte3, "config byte 3")
        if config_byte3 == 0:
            return ["return_kok"]
        actions.append("call_slot5")
        if _exact_bool(apply_status_ok, "apply_status_ok"):
            return actions + ["return_kok"]
        if _exact_bool(s0_nonempty, "s0_nonempty"):
            return actions + ["call_setter_6099e70"]
        return actions + ["return_kok"]
    config_byte0 = _byte(config_byte0, "config byte 0")
    if config_byte0 == 0:
        actions.append("delimiter_prestep")
        actions.append("call_prestep_6098510")
    actions.append("call_apply_609c8c0")
    config_byte3 = _byte(config_byte3, "config byte 3")
    if config_byte3 != 0:
        return actions + ["call_setter_6099e70"]
    if _exact_bool(apply_status_ok, "apply_status_ok"):
        return actions + ["return_kok"]
    if _exact_bool(s0_nonempty, "s0_nonempty"):
        return actions + ["call_setter_6099e70"]
    return actions + ["return_kok"]


def nullchecked_entry(object_is_null, map_empty):
    """Model of 0x609e2d0.

    Returns (status, forwarded_to_slot9).
    """
    _require_fields('NULL_OBJECT_CODE', 'NULL_OBJECT_MESSAGE', 'Status', '_exact_bool')
    if _exact_bool(object_is_null, "object_is_null"):
        if _exact_bool(map_empty, "map_empty"):
            return Status(0), False
        return Status(NULL_OBJECT_CODE, NULL_OBJECT_MESSAGE), False
    return Status(0), True


def map_find(entries, key):
    """Model of 0x609a1b0: returns the value for key, or None."""
    _require_fields('_exact_entries', '_exact_str')
    return _get_strict(_exact_entries(entries), _exact_str(key, "key"))


def map_erase(entries, key):
    """Model of 0x609a2f0: remove key; returns True when it was present."""
    _require_fields('_exact_entries', '_exact_str')
    _exact_entries(entries)
    key = _exact_str(key, "key")
    if key in entries:
        del entries[key]
        return True
    return False


def map_clear(entries):
    """Model of 0x5d5b300: drop every entry."""
    _require_fields('_exact_entries')
    _exact_entries(entries).clear()


def find_uses_linear_scan(element_count):
    """0x609a1b0 walks the node list while element_count <= 20."""
    _require_fields('FIND_LINEAR_MAX_ELEMENTS', '_qword')
    return _qword(element_count, "element count") \
        <= FIND_LINEAR_MAX_ELEMENTS


def slot9_entry_arg5():
    """0x6097150 zeroes arg5 (r8) before forwarding to the tail."""
    return 0
