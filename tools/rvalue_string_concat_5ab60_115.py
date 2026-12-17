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
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValueError("%s must be a bytes-like buffer" % name)
    return bytes(value)



def capacity(string):
    # Capacity is the qword at +0x10 (heap form).
    if string["sso"]:
        return SSO_CAPACITY
    return _exact(string["capacity"], "capacity") & ((1 << 64) - 1)


def make_string(data, capacity=None, sso=None):
    data = _bytes_like(data, "string data")
    if sso is None:
        sso = len(data) <= SSO_CAPACITY
    if capacity is not None:
        capacity = _exact(capacity, "capacity")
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
    lhs_bytes = _bytes_like(lhs["bytes"], "lhs bytes")
    rhs_bytes = _bytes_like(rhs["bytes"], "rhs bytes")
    total = len(lhs_bytes) + len(rhs_bytes)
    lhs_capacity = capacity(lhs)
    if total > lhs_capacity:
        rhs_capacity = capacity(rhs)
        if total <= rhs_capacity:
            result = make_string(lhs_bytes + rhs_bytes,
                                 0 if rhs["sso"] else rhs_capacity, rhs["sso"])
            return result, "insert", dict(lhs), "moved_from"
    if total > MAX_SIZE:
        raise LengthError("basic_string::append")

    # 0x5d5abd5 tests the pointer returned by _M_append. A short heap
    # string keeps its allocation. Both copy paths join at 0x5d5abe9.
    if lhs["sso"] and total <= SSO_CAPACITY:
        result = make_string(lhs_bytes + rhs_bytes)
    else:
        cap = _grown_capacity(lhs_capacity, total)
        result = make_string(lhs_bytes + rhs_bytes, cap, False)
    return result, "append", empty_sso(), dict(rhs)
