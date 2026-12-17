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

After-states on the append path: a heap lhs is stolen into the
result and reset to an empty SSO string; an SSO lhs keeps its
appended bytes (the result is a byte copy, so no double ownership
arises). On the insert path the rhs is move-constructed into the
result and is left moved-from; the lhs is untouched.
In every path the result is SSO exactly when total <= 15.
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
    result_bytes = lhs_bytes + rhs_bytes
    lhs_capacity = capacity(lhs)
    # A heap result carries a real capacity: the insert path
    # move-constructs rhs (its buffer and capacity survive), the
    # append path steals lhs's buffer, after _M_append has grown it
    # when the total does not fit (see _grown_capacity).
    # rhs capacity stays unread when lhs alone already fits, as the
    # pinned path choice short-circuits there.
    if total > lhs_capacity:
        rhs_capacity = capacity(rhs)
        if total <= rhs_capacity:
            result = {"bytes": result_bytes,
                      "capacity": 0 if total <= SSO_CAPACITY
                      else rhs_capacity,
                      "sso": total <= SSO_CAPACITY}
            return result, "insert", dict(lhs), "moved_from"
    result = {"bytes": result_bytes,
              "capacity": 0 if total <= SSO_CAPACITY
              else _grown_capacity(lhs_capacity, total),
              "sso": total <= SSO_CAPACITY}
    if total > MAX_SIZE:
        raise LengthError("basic_string::append")
    if lhs["sso"] and total <= SSO_CAPACITY:
        lhs_after = {"bytes": result_bytes, "capacity": 0, "sso": True}
    elif lhs["sso"]:
        lhs_after = empty_sso()
    else:
        lhs_after = empty_sso()
    return result, "append", lhs_after, dict(rhs)
