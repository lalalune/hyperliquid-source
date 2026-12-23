"""Python model of node #115's gated de-accumulation leaf at 0x5f6b620.

RE-001 work item: research/work-items/RE-001-deaccum-leaf-115/.
The leaf takes (base, element) in (rdi, rsi) and returns void. All
arithmetic below is wrapping 64-bit, matching the native code: the
+0xb5 flag byte gates the whole update, and the three counter
updates exactly reverse three of the accumulation leaf's updates.
"""

MASK64 = (1 << 64) - 1

def _pinned(name, expected):
    # MASK64 is the qword mask every counter and
    # element field wraps at in the gated
    # de-accumulation leaf 0x5f6b620 (fb0 += e88
    # - e80, fc0 -= 1, fb8 -= e88): narrowed, the
    # three counter updates wrapped at another
    # width than the native qwords, spelling
    # counters no accumulation reversal produces.
    # Checked only on the taken arm: the zero-flag
    # arm still reads no counter fields at all.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)

def _pinned_constants():
    _pinned('MASK64', (1 << 64) - 1)




def _u64(value, name="value"):
    # Counter/element fields are qwords read exactly: bool and
    # non-integer spellings refuse instead of aliasing a qword.
    if type(value) is not int:
        raise ValueError("%s is not an exact integer" % name)
    return value & MASK64


def _flag(value):
    if type(value) is not int:
        raise ValueError("b5 is not an exact integer")
    return value & 0xFF


def _exact_dict(value, name):
    # The counter/element records are plain dicts: a dict
    # subclass can lie through __getitem__/__contains__ about
    # the flag byte and counters the leaf reads and stores.
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    return value


def _field(record, field, owner):
    # The field name itself must be spelled by an exact str key:
    # a str subclass key hash-equals the field name without being
    # it (and a lying subclass can claim equality with a name it
    # does not spell), so membership alone would read a flag byte
    # or counter the record never carried under that field.
    if not any(type(key) is str and key == field for key in record):
        raise KeyError("%s is missing %s" % (owner, field))
    return record[field]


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
    # The flag byte gates the whole update: a zero byte returns
    # without reading the counter or element qwords, so their
    # presence is only required on the taken arm below.
    if _flag(_field(element, "b5", "element")) == 0:
        return False
    _pinned_constants()
    _exact_dict(base, "base")
    # Validate every qword before the first store, so a malformed
    # field refuses with the counters untouched.
    fb0 = _u64(_field(base, "fb0", "base"), "fb0")
    fb8 = _u64(_field(base, "fb8", "base"), "fb8")
    fc0 = _u64(_field(base, "fc0", "base"), "fc0")
    e80 = _u64(_field(element, "80", "element"), "80")
    e88 = _u64(_field(element, "88", "element"), "88")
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
    # Same gate as deaccumulate: a zero flag byte reads no obj
    # counter fields either.
    if _flag(_field(element, "b5", "element")) == 0:
        return False
    _pinned_constants()
    _exact_dict(obj, "obj")
    base = {"fb0": _field(obj, "ff0", "obj"),
            "fb8": _field(obj, "ff8", "obj"),
            "fc0": _field(obj, "1000", "obj")}
    applied = deaccumulate(base, element)
    if applied:
        obj["ff0"], obj["ff8"], obj["1000"] = (
            base["fb0"], base["fb8"], base["fc0"])
    return applied
