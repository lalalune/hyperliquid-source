"""Regression: respelled (str-subclass) field keys, node #115.

proportional_share (0x5f6ad70) and the provider dispatch factory
(0x5ffabd0 / dispatcher 0x5ffa710) read modelled fields from the
instance dict. Only an exact str key is the documented field: a
str-subclass key hash-equal to the field name must refuse like a
deleted field instead of supplying the value. Fields on an
early-return arm of proportional_share stay unread.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from proportional_share_115 import ShareObject, proportional_share  # noqa: E402
from provider_dispatch_factory_115 import Status  # noqa: E402


class Respelled(str):
    pass


def _respell(obj, name):
    obj.__dict__[Respelled(name)] = obj.__dict__.pop(name)
    return obj


def _refused(fn):
    try:
        fn()
    except ValueError:
        return True
    return False


def test_proportional_respelled_total_refuses():
    obj = _respell(ShareObject(0, 100, 0, 0, []), "total")
    assert _refused(lambda: proportional_share(obj))


def test_proportional_respelled_count_refuses():
    obj = _respell(ShareObject(10, 100, 30, 0, []), "count")
    assert _refused(lambda: proportional_share(obj))


def test_proportional_early_arm_fields_unread():
    obj = ShareObject(0, 100, 0, 0, [])
    del obj.count
    del obj.entries
    assert proportional_share(obj) == 0
    obj = ShareObject(10, 100, 30, 0, [])
    del obj.entries
    assert proportional_share(obj) == 70


def test_provider_respelled_code_refuses():
    status = _respell(Status(code=0, message=""), "code")
    assert _refused(status.is_ok)


def test_exact_fields_still_read():
    assert proportional_share(ShareObject(10, 100, 30, 0, [])) == 70
    assert Status(code=0, message="").is_ok() is True


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
