"""Model of the RE-001 type-22 apply delegate and serializer helper (node #115).

Pinned against node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Evidence packet: research/work-items/RE-001-type22-delegates-115/
(whole-function objdump excerpts + semantic records.json + verify.py).

Pinned semantics
----------------
* 0x609a740 (type-22 apply delegate, sole caller 0x609b80f inside
  apply-created 0x609b700): resolves the target field from the record
  offset (+0x00) and flags (+0xb0), copies the 0x50-byte ConfigOptions,
  then dispatches on record flags bit 0x100 and ConfigOptions+0x04.
* 0x60971c0 (serializer helper): calls the object's vtable slot 12
  (0x609de80) and braces the result when it contains '='.
* 0x609de80 (vtable slot 12): emits
  [rcx-arg] + "id" + "=" + id + [ConfigOptions+0x08] + [nested options]
  when ConfigOptions+0x28 != 1, the id is non-empty, and the nested
  options are non-empty; otherwise the bare id.
* 0x61d1390 ends_with, 0x61d13e0 starts_with: the string predicates
  the delegate uses for the ".id" suffix and key comparisons.
* Status: code 0 = kOk; code 4 = kInvalidArgument with the prefix
  "Option not changeable: " (literal 0x4341c2).
"""
from __future__ import annotations
def _startswith_strict(value, prefix, *args):
    """startswith() that refuses an empty computed prefix.

    value.startswith(prefix) with a computed prefix that happens to
    be "" (or b"", an empty tuple, or a tuple containing "") matches
    every value: "anything".startswith("") is True, so a prefix that
    silently collapsed to empty -- a missing field, a stripped
    marker, an empty config entry -- turns this check into an
    unconditional pass instead of failing where the prefix was
    produced. Reject an empty prefix; a non-empty prefix (including
    a tuple of non-empty prefixes and the optional start/end slice
    arguments) delegates unchanged to value.startswith.
    """
    prefixes = prefix if isinstance(prefix, tuple) else (prefix,)
    if not prefixes or any(isinstance(p, (str, bytes)) and not p
                           for p in prefixes):
        raise ValueError(
            "startswith prefix is empty; refusing an unconditional "
            "match for %r" % (value,))
    return value.startswith(prefix, *args)



ARTIFACT_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
DEREF_FLAG_MASK = 0x200 | 0x400 | 0x800
FLAG_0X100 = 0x100
NOT_CHANGEABLE_PREFIX = "Option not changeable: "

# Pinned addresses (node #115).
DELEGATE = 0x609A740
SERIALIZER_HELPER = 0x60971C0
SLOT12 = 0x609DE80
GET_ID = 0x5D32A30
SLOT10_CORE = 0x60986B0
ENDS_WITH = 0x61D1390
STRING_COMPARE = 0x61D13E0


def _exact(value, name, mask=(1 << 64) - 1):
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _bytes_like(value, name):
    # Exact shapes only: a str subclass spells its UTF-8 bytes
    # through an encode override and a bytes/bytearray subclass
    # spells the span, so the predicate would compare bytes
    # nobody stored.
    if type(value) is str:
        try:
            return value.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("%s must be encodable text" % name)
    if type(value) in (bytes, bytearray):
        return bytes(value)
    if type(value) is memoryview:
        if value.ndim != 1 or not value.c_contiguous:
            # tobytes() would compact a strided view or flatten a
            # multi-dimensional one, spelling a span (e.g. a
            # fabricated ".id" suffix) that exists nowhere
            # contiguous in the buffer the caller supplied.
            raise ValueError("%s must be a contiguous bytes-like buffer" % name)
        return value.tobytes()
    raise ValueError("%s must be text or a bytes-like buffer" % name)


def _text(value, name):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % name)
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("%s must be exact text" % name)
    return value


def resolve_field(store, base, offset, flags):
    """Resolve the delegate's target: base + record offset, deref once when
    any of record flags 0x200/0x400/0x800 is set (0x609a740, 0x609a7a6-0x609a7b7).

    ``store`` maps a field address to the pointer it holds; ``base`` None
    (null options-base) yields a null target. When no deref bit is set the
    field address itself is the target.
    """
    # Offset/flags are dwords, read even on the null-base arm so
    # a malformed spelling refuses the same way either way.
    offset = _exact(offset, "record offset", 0xFFFFFFFF)
    flags = _exact(flags, "record flags", 0xFFFFFFFF)
    if base is None:
        return None
    base = _exact(base, "options base")
    if base == 0:
        return None
    signed_offset = (offset ^ 0x80000000) - 0x80000000
    addr = (base + signed_offset) & ((1 << 64) - 1)
    if flags & DEREF_FLAG_MASK:
        # The store is read only on this arm, as the documented
        # address->pointer map: a dict subclass can fabricate the
        # target through __getitem__, and a list/str store spells
        # an element/character at a small address. Only an exact
        # int key is the stored qword address: a bool/float or
        # int-subclass key hash-equals it without being it. A
        # missing exact slot keeps KeyError.
        if type(store) is not dict:
            raise ValueError("store must be an exact dict")
        for key in store:
            if type(key) is int and key == addr:
                return store[key]
        raise KeyError(addr)
    return addr


def ends_with(haystack, suffix):
    """0x61d1390: haystack.size() >= suffix.size() and the tail bytes match."""
    haystack = _bytes_like(haystack, "haystack")
    suffix = _bytes_like(suffix, "suffix")
    if len(haystack) < len(suffix):
        return False
    return haystack.endswith(suffix)


def string_compare(a, b):
    """Historical label for 0x61d13e0, a boolean starts-with predicate.

    It compares the shorter byte span, then accepts only when b fits in a.
    Text inputs denote their UTF-8 bytes; bytes inputs preserve arbitrary data.
    """
    return _startswith_strict(_bytes_like(a, "a"), _bytes_like(b, "b"))


def slot12_emit(rcx_arg, obj_id, delimiter, nested_options, config_plus28):
    """0x609de80: the shared nested-Configurable serializer.

    ``delimiter`` is the ConfigOptions+0x08 string; ``nested_options`` is
    the 0x60985e0 output. The long emission happens only when
    config+0x28 != 1, the id is non-empty, and the nested options are
    non-empty; otherwise the bare id is returned.
    """
    # config+0x28 is read at qword width (unlike the +0x04 dword):
    # a wide spelling such as (1 << 32) | 1 is not 1.
    # obj_id is read on both arms; the long-arm texts only there.
    obj_id = _text(obj_id, "object id")
    if _exact(config_plus28, "config +0x28") != 1 and obj_id:
        # The nested options are read on this arm, so a falsy
        # non-text spelling (0/[]/None/False) must refuse
        # instead of spelling the empty nested output and
        # taking the bare-id arm. On the config==1 and
        # empty-id arms they stay unread, as before.
        nested = _text(nested_options, "nested options")
        if nested:
            return (_text(rcx_arg, "rcx arg") + "id" + "=" + obj_id
                    + _text(delimiter, "delimiter") + nested)
    return obj_id


def brace_wrap(options):
    """0x60971c0: empty output or no '=' -> verbatim; otherwise
    '{' + output + '}'."""
    options = _text(options, "options")
    if not options or "=" not in options:
        return options
    return "{" + options + "}"


def status_ok():
    """0x609a740 @ 0x609aacf: Status code 0, empty message."""
    return (0, "")


def status_not_changeable(name):
    """0x609a740 @ 0x609ae22 / 0x609b217: Status ctor 0x61cf670, code 4
    (kInvalidArgument), message prefix + the option name."""
    return (4, NOT_CHANGEABLE_PREFIX + _text(name, "name"))


def delegate_decision(*, flags, config_plus4, name, remaining_key, value,
                      target_id, target_is_null=False):
    """Select a local outcome or unresolved callee boundary in 0x609a740.

    The resolved field target controls the null test. Virtual dispatch assumes
    valid receiver objects and normal returns. Callee outcomes remain delegated.
    """
    flags = _exact(flags, "record flags", 0xFFFFFFFF)
    config_plus4 = _exact(config_plus4, "config +0x04", 0xFFFFFFFF)
    name = _text(name, "name")
    remaining_key = _text(remaining_key, "remaining key")
    value = _text(value, "value")
    target_id = _text(target_id, "target id")
    if type(target_is_null) is not bool:
        raise ValueError("target_is_null must be an exact bool")
    if flags & FLAG_0X100 or config_plus4 == 0:
        if remaining_key == name or remaining_key == "id" or ends_with(name, ".id"):
            return ("configure_slot10", (name, remaining_key, value))
        if not value:
            return ("ok", status_ok())
        if target_is_null or not string_compare(remaining_key, target_id + "."):
            return ("configure_slot10", (name, remaining_key, value))
        if "=" in value:
            return ("set_via_equals", (name, value))
        return ("forward_no_equals", (name, value))
    if target_is_null:
        if not value:
            return ("ok", status_ok())
        return ("error", status_not_changeable(name))
    if ends_with(name, ".id"):
        if value == target_id:
            return ("ok", status_ok())
        return ("error", status_not_changeable(name))
    if remaining_key == name or remaining_key == "id":
        return ("configure_by_id", (name, value))
    return ("forward_no_equals", (name, value))
