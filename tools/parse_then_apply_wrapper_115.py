"""Python model of the node #115 parse-then-apply wrapper 0x60c1bb0 (RE-001).

The wrapper (FDE 0x60c1bb0..0x60c1cc5) parses an option string into a
temporary stack map and then applies the map to an options struct:
  1. build a stack unordered_map<string,string> (single bucket),
  2. parse via the map parser 0x60c1190 (algorithm pinned by #4320/#4349:
     strip, unwrap outer braces while length > 2, split on ';', each
     segment needs '=', duplicate keys last-wins through operator[]),
  3. on parse failure copy the parse Status into *out and destroy the
     temporary map (the apply stage is never reached),
  4. on parse success apply via the apply loop 0x60c18b0 (#4237) with the
     exact six-arg forwarding, then destroy the temporary map.

Status codes follow RocksDB: kOk 0, kNotFound 1, kInvalidArgument 4.
"""

import numbers

from options_string_parser_115 import parse

OK = 0
NOT_FOUND = 1
INVALID_ARGUMENT = 4

MISMATCHED = "Mismatched key value pair, '=' expected"
UNEXPECTED_CHAR = "Unexpected char in key"
EMPTY_KEY = "Empty key found"
UNRECOGNIZED = "Unrecognized option"
NOT_FOUND_OPTION = "Could not find option"

# Verification value 4: the per-entry apply returns kOk immediately and
# never parses or dumps the entry (#4311).
VERIFICATION_SKIP = 4


def _byte(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & 0xFF


MASK64 = (1 << 64) - 1


def _exact_dict(value, name):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    for key in value:
        if type(key) is not str:
            raise ValueError("%s keys must be exact strings" % name)
    return value


def _exact_str(value, name):
    if type(value) is not str:
        raise ValueError("%s must be an exact string" % name)
    return value


def _is_null_pointer(value):
    """A pointer qword is null as None, 0, or 2**64 wrapping to 0;
    opaque non-integer tokens stay live."""
    # Bool/float/int-subclass spellings are numeric, not opaque
    # tokens: False, 0.0 and an int subclass wrapping to 0 alias
    # the null qword by value, yet fell through as live pointers
    # and applied the entry. Refuse them like the sibling
    # exactness models; this runs only on the value-parse arm,
    # so arms that never read arg5 stay unread.
    # Decimal/Fraction/complex spellings alias the same way.
    if isinstance(value, numbers.Number) and type(value) is not int:
        raise ValueError("arg5 is not a pointer value: %r" % (value,))
    return value is None or (type(value) is int
                             and value & MASK64 == 0)


class Status:
    """A 16-byte RocksDB Status: code + message (ownership transfers)."""

    def __init__(self, code=OK, message=""):
        self.code = code
        self.message = message

    @property
    def ok(self):
        # 0x60c1c33 (cmpb $0x0,(%rsp)) and 0x60c1962/0x60c1a81 (movzbl 0x40(%rsp),%eax; test %al,%al):
        # Status::code_ is tested at byte width (+0x00).
        return _byte(self.code, "status code") == OK

    def __repr__(self):
        return f"Status({self.code}, {self.message!r})"


def parse_kv_text(text):
    """The map parser 0x60c1190. Returns (Status, entries dict).

    The wrapper destroys its temporary map after a failed parse, so no
    entries are reported then.
    """
    code, message, entries = parse(text)
    # 0x60c1c33 (cmpb $0x0,(%rsp)): only the low Status::code_ byte determines failure.
    return Status(code, message), {} if _byte(code, "status code") != OK else entries


def _not_found(prefix, key):
    # Both 0x60beff1 and 0x60c1b0e call the #115 status constructor.
    # 0x61cf720..0x61cf730 writes 0x203a only for a nonempty second slice.
    return Status(NOT_FOUND, prefix + (": " + key if key else ""))


def apply_loop(parsed, type_info, options_base_first_byte, arg5, overflow):
    """Model of the apply loop 0x60c18b0 (#4237) as the wrapper drives it.

    parsed: the temporary map (insertion-ordered dict).
    type_info: name -> record dict; only membership and the
        'verification' field are consulted here.
    options_base_first_byte: the byte at options_base + 0x00.
    arg5: the wrapper's opaque arg5; the per-entry apply requires it
        non-null on the value-parse path (else kNotFound
        'Could not find option: ' followed by the key). None or an integer
        with its low 64 bits clear models a null arg5.
    overflow: dict or None. Non-null: unknown keys are diverted into
        it (operator[] assign). None: unknown keys error or skip.

    Returns (Status, applied dict, overflow dict-or-None). Entries
    applied before a failure stay applied; the loop stops at the first
    failure.
    """
    # Exact shapes only: a dict subclass lying through items()/get()
    # or a str subclass aliasing through __hash__/__eq__ could spell
    # an entry, a type record or a verification-4 skip the map does
    # not hold, and a float 4.0 spelled the skip by equality.
    _exact_dict(parsed, "parsed map")
    # Pre-validate every entry before the first side effect:
    # validating in loop order diverted unknown keys into the
    # caller's overflow map and only then refused a later
    # malformed record, leaving a half-applied map behind an
    # exception. Arms that never read a value (verification
    # skip) keep it unread here too.
    _exact_dict(type_info, "type info")
    if overflow is not None:
        _exact_dict(overflow, "overflow map")
    for _key, _value in parsed.items():
        _exact_str(_key, "option key")
        _record = type_info.get(_key)
        if _record is not None:
            _exact_dict(_record, "type record")
            _verification = _record.get("verification", 0)
            if type(_verification) is not int:
                raise ValueError("verification must be an exact integer")
            if (_verification & 0xFFFFFFFF) == VERIFICATION_SKIP:
                continue
        _exact_str(_value, "option value")
    applied = {}
    for key, value in parsed.items():
        _exact_str(key, "option key")
        _exact_dict(type_info, "type info")
        record = type_info.get(key)
        if record is not None:
            _exact_dict(record, "type record")
            verification = record.get("verification", 0)
            if type(verification) is not int:
                raise ValueError("verification must be an exact integer")
            # OptionTypeInfo::verification_ (+0xd4) is a 32-bit dword.
            if (verification & 0xFFFFFFFF) == VERIFICATION_SKIP:
                continue
            if _is_null_pointer(arg5):
                return _not_found(NOT_FOUND_OPTION, key), applied, overflow
            applied[key] = _exact_str(value, "option value")
            continue
        if overflow is not None:
            _exact_dict(overflow, "overflow map")
            overflow[key] = _exact_str(value, "option value")
            continue
        if _byte(options_base_first_byte,
                 "options base first byte") != 0:
            continue
        return _not_found(UNRECOGNIZED, key), applied, overflow
    return Status(OK), applied, overflow


def parse_then_apply(input_text, type_info, options_base_first_byte=0,
                     arg5="context", overflow=None):
    """Model of the wrapper 0x60c1bb0 itself.

    Returns (Status, applied dict, overflow dict-or-None,
    temp_map_destroyed). The temporary map is destroyed on both paths
    (the map dtor 0x5d36110 runs at 0x60c1c53 either way); on parse
    failure the parse Status is copied verbatim into out and the apply
    stage is never reached, so applied is empty.
    """
    parse_status, temp_map = parse_kv_text(input_text)
    if not parse_status.ok:
        # Failure path (0x60c1c33): copy the parse Status into *out,
        # destroy the temporary map, return out.
        return parse_status, {}, overflow, True
    status, applied, overflow = apply_loop(
        temp_map, type_info, options_base_first_byte, arg5, overflow)
    # Success path (0x60c1c92): the apply loop writes into out
    # directly; the temporary map is destroyed afterwards.
    return status, applied, overflow, True
