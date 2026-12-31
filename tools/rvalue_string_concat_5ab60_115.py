"""Model of node #115 routine 0x5d5ab60: libstdc++ string concatenation
of two string rvalues (operator+ for basic_string&&, basic_string&&).

Representation: a string object is a dict with keys
  bytes    -- the character bytes (without the terminating NUL)
  capacity -- heap capacity when not SSO; ignored when SSO
  sso      -- True when the short-string form is in use (capacity 15)

Layout pinned from the routine: data pointer at +0x00, size at +0x08,
SSO buffer / heap capacity at +0x10; SSO capacity is 15.

Path choice, exactly as the branch structure pins it:
  total = len(lhs) + len(rhs)
  if total > capacity(lhs) and total <= capacity(rhs):
      path = "insert"  (rhs.insert(0, lhs) via _M_replace, then move)
  else:
      path = "append"  (lhs.append(rhs) via _M_append, then steal lhs)
  On the append path, total > 0x3fffffffffffffff raises LengthError
  with the routine's own message, "basic_string::append".
  On the insert path the routine performs no such check itself;
  length handling there lives inside _M_replace and is not modelled.

After _M_append, the result takes the returned string's representation.
Both the heap transfer and the inline copy reset lhs to empty SSO.
When lhs and rhs are the same object, that reset is rhs's state too.
On insert, rhs moves into the result and lhs stays untouched.
The imported library's growth policy is a separate model assumption.
"""

MAX_SIZE = 0x3FFFFFFFFFFFFFFF


class LengthError(ValueError):
    """Mirrors the routine's __throw_length_error on the append path."""
SSO_CAPACITY = 15

def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _bytes_like(value, name):
    # Exact buffer spellings only: a bytes/bytearray subclass can
    # lie through __len__/__getitem__ about the character bytes
    # the concatenation reads.
    if type(value) not in (bytes, bytearray, memoryview) or (
            type(value) is memoryview and (value.ndim != 1
                                           or not value.c_contiguous)):
        # bytes() compacts a strided view into a string that
        # exists nowhere contiguously in the caller buffer, and
        # flattens a multi-dimensional view the same way: a
        # contiguous 2-D cast still passes c_contiguous while
        # spelling bytes in an order nobody stored flat.
        raise ValueError("%s must be a bytes-like buffer" % name)
    return bytes(value)


def _exact_string(string, name):
    # A string object is the documented plain dict: a dict
    # subclass can answer bytes/capacity/sso inconsistently
    # across the path-choice reads.
    if type(string) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    return string


def _field(string, name):
    # Only an exact str key is the stored string field: a
    # str-subclass key hash-equals the documented name, so
    # string[name] spelled bytes/capacity/sso from a field
    # nobody stored under that name. A missing exact field
    # keeps the KeyError a missing field already raised.
    for key in string:
        if type(key) is str and key == name:
            return string[key]
    raise KeyError(name)


def _sso(string):
    # sso is the short-string flag, an exact bool: a truthy
    # "false" took the SSO arm (capacity 15, inline copy) for a
    # heap string and a falsy [] the heap arm for an SSO one.
    value = _field(string, "sso")
    if type(value) is not bool:
        raise ValueError("sso must be an exact bool")
    return value



def capacity(string):
    # Capacity is the qword at +0x10 (heap form).
    _exact_string(string, "string")
    if _sso(string):
        return SSO_CAPACITY
    return _exact(_field(string, "capacity"), "capacity") & ((1 << 64) - 1)


def make_string(data, capacity=None, sso=None):
    data = _bytes_like(data, "string data")
    if sso is None:
        sso = len(data) <= SSO_CAPACITY
    elif type(sso) is not bool:
        raise ValueError("sso must be an exact bool")
    if capacity is not None:
        capacity = _exact(capacity, "capacity")
    # The representation invariants the concat paths read:
    # an SSO string holds at most SSO_CAPACITY bytes inline,
    # and a heap string's capacity covers its size. Building
    # either impossible shape (or a heap string with the
    # capacity omitted, stored as 0) spelled a string whose
    # capacity() no allocation could have.
    if sso and len(data) > SSO_CAPACITY:
        raise ValueError("sso string over SSO capacity")
    if not sso and capacity is None:
        capacity = len(data)
    if not sso and (capacity & ((1 << 64) - 1)) < len(data):
        raise ValueError("heap capacity below string size")
    return {"bytes": data,
            "capacity": (capacity or 0) & ((1 << 64) - 1), "sso": sso}


def _grown_capacity(old, needed):
    """Capacity after _M_append, which #115 imports from libstdc++.so.6.

    A buffer that fits is kept. Otherwise _M_create at least doubles
    the old capacity, limited to max_size.
    """
    if needed <= old:
        return old
    return max(needed, min(2 * old, MAX_SIZE))


def empty_sso():
    return {"bytes": b"", "capacity": 0, "sso": True}


def concat(lhs, rhs):
    """Return (result, path, lhs_after, rhs_after).

    rhs_after is the string object, or the string "moved_from" on the
    insert path, where the routine move-constructs the result out of
    rhs and leaves rhs's fields unpinned.
    """
    _exact_string(lhs, "lhs")
    _exact_string(rhs, "rhs")
    lhs_bytes = _bytes_like(_field(lhs, "bytes"), "lhs bytes")
    rhs_bytes = _bytes_like(_field(rhs, "bytes"), "rhs bytes")
    total = len(lhs_bytes) + len(rhs_bytes)
    lhs_capacity = capacity(lhs)
    if total > lhs_capacity:
        rhs_capacity = capacity(rhs)
        if total <= rhs_capacity:
            result = make_string(lhs_bytes + rhs_bytes,
                                 0 if _sso(rhs) else rhs_capacity,
                                 _sso(rhs))
            return result, "insert", dict(lhs), "moved_from"
    if total > MAX_SIZE:
        raise LengthError("basic_string::append")

    # 0x5d5abd5 tests the pointer returned by _M_append. A short heap
    # string keeps its allocation. Both copy paths join at 0x5d5abe9.
    if _sso(lhs) and total <= SSO_CAPACITY:
        result = make_string(lhs_bytes + rhs_bytes)
    else:
        cap = _grown_capacity(lhs_capacity, total)
        result = make_string(lhs_bytes + rhs_bytes, cap, False)
    # 0x5d5abed..0x5d5abf8 reset the object _M_append returned, which
    # is lhs. If rsi == rdx that is also rhs, so rhs is left empty.
    # (The insert path cannot alias: it needs total > capacity(lhs)
    # and total <= capacity(rhs).)
    rhs_after = empty_sso() if rhs is lhs else dict(rhs)
    return result, "append", empty_sso(), rhs_after
