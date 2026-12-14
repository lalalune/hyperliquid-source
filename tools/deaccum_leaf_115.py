"""Python model of node #115's gated de-accumulation leaf at 0x5f6b620.

RE-001 work item: research/work-items/RE-001-deaccum-leaf-115/.
The leaf takes (base, element) in (rdi, rsi) and returns void. All
arithmetic below is wrapping 64-bit, matching the native code: the
+0xb5 flag byte gates the whole update, and the three counter
updates exactly reverse three of the accumulation leaf's updates.
"""

MASK64 = (1 << 64) - 1


def _u64(value, name="value"):
    # Counter/element fields are qwords read exactly: bool and
    # non-integer spellings refuse instead of aliasing a qword.
    if type(value) is not int:
        raise ValueError("%s is not an exact integer: %r" % (name, value))
    return value & MASK64


def _flag(value):
    if type(value) is not int:
        raise ValueError("b5 is not an exact integer: %r" % (value,))
    return value & 0xFF


def _exact_dict(value, label):
    # The mappings are documented plain dicts. A bare ``field in
    # mapping`` membership test aliases other shapes: a list or
    # string containing the field name passes and then crashes
    # with TypeError on the subscript, and a dict subclass can
    # override the accessors the model reads and stores through.
    # Require the exact dict shape instead.
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % label)


def deaccumulate(base, element):
    """Apply the leaf to base counters for one element.

    base: a mapping with the counter fields "fb0", "fb8" and "fc0"
    (the qwords at base+0xfb0, base+0xfb8 and base+0xfc0).
    element: a mapping with "b5" (the flag byte at element+0xb5)
    and "80" and "88" (the qwords at element+0x80 and element+0x88).
    Returns True when the flag gate passed and the counters were
    updated, False when the flag byte was zero and nothing changed.
    Raises KeyError when a required field is absent, so a caller
    cannot silently model a partially known object.
    """
    _exact_dict(element, "element")
    if "b5" not in element:
        raise KeyError("element is missing b5")
    # The flag byte gates the whole update: a zero byte returns
    # without reading the counter or element qwords, so their
    # presence is only required on the taken arm below. The base
    # shape is likewise only checked on the taken arm, where the
    # counters are actually read.
    if _flag(element["b5"]) == 0:
        return False
    _exact_dict(base, "base")
    for field in ("fb0", "fb8", "fc0"):
        if field not in base:
            raise KeyError("base is missing %s" % field)
    for field in ("80", "88"):
        if field not in element:
            raise KeyError("element is missing %s" % field)
    # Validate every qword before the first store, so a malformed
    # field refuses with the counters untouched.
    fb0 = _u64(base["fb0"], "fb0")
    fb8 = _u64(base["fb8"], "fb8")
    fc0 = _u64(base["fc0"], "fc0")
    e80 = _u64(element["80"], "80")
    e88 = _u64(element["88"], "88")
    base["fb0"] = _u64(fb0 + e88 - e80)
    base["fc0"] = _u64(fc0 - 1)
    base["fb8"] = _u64(fb8 - e88)
    return True


def deaccumulate_from_obj(obj, element):
    """Apply the leaf using caller terms (base = obj+0x40).

    obj must carry "ff0", "ff8" and "1000" (the counters at obj+0xff0,
    obj+0xff8 and obj+0x1000, following the accumulation-leaf item's
    convention). The element mapping is the same as deaccumulate's.
    Returns True when the update applied, False on a zero flag byte.
    """
    _exact_dict(element, "element")
    if "b5" not in element:
        raise KeyError("element is missing b5")
    # Same gate as deaccumulate: a zero flag byte reads no obj
    # counter fields either, so the obj shape is only checked on
    # the taken arm.
    if _flag(element["b5"]) == 0:
        return False
    _exact_dict(obj, "obj")
    for field in ("ff0", "ff8", "1000"):
        if field not in obj:
            raise KeyError("obj is missing %s" % field)
    base = {"fb0": obj["ff0"], "fb8": obj["ff8"], "fc0": obj["1000"]}
    applied = deaccumulate(base, element)
    if applied:
        obj["ff0"], obj["ff8"], obj["1000"] = (
            base["fb0"], base["fb8"], base["fc0"])
    return applied
