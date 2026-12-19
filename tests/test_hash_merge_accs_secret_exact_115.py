"""Exact secret-buffer type for hash_merge_accs_61c27f0_115.

The native merge body reads exactly the 64 secret bytes at the
handed pointer. A bytes/bytearray subclass overriding __bytes__
makes bytes(secret) read a different window than the buffer
handed in, so subclasses must refuse like the exact list/tuple
accumulator and exact-int checks in the same module.
Standalone: python3 tests/test_hash_merge_accs_secret_exact_115.py
"""
import importlib.util
import pathlib
import sys

_TOOL = (pathlib.Path(__file__).resolve().parent.parent
         / "tools" / "hash_merge_accs_61c27f0_115.py")
_spec = importlib.util.spec_from_file_location(
    "hash_merge_accs_61c27f0_115", _TOOL)
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)
merge_accs = _mod.merge_accs

ACC = [0] * 8
ZERO = bytes(64)


class _SpoofBytes(bytes):
    def __bytes__(self):
        return b"\xff" * 64


class _SpoofBytearray(bytearray):
    def __bytes__(self):
        return b"\xff" * 64


class _PlainBytes(bytes):
    pass


class _PlainBytearray(bytearray):
    pass


def _refuses(secret):
    try:
        merge_accs(ACC, secret, 0)
    except ValueError:
        return True
    return False


def test_exact_buffers_accepted_and_equal():
    expected = merge_accs(ACC, ZERO, 0)
    assert merge_accs(ACC, bytearray(ZERO), 0) == expected
    assert merge_accs(ACC, memoryview(ZERO), 0) == expected
    # Bytes past the 64-byte window are still ignored.
    assert merge_accs(ACC, ZERO + b"\xff" * 8, 0) == expected


def test_secret_subclasses_refused():
    # __bytes__ spoofs: stored zeros, bytes() reads 0xff window.
    assert _refuses(_SpoofBytes(ZERO))
    assert _refuses(_SpoofBytearray(ZERO))
    # Plain subclasses refuse too, matching exact-type checks.
    assert _refuses(_PlainBytes(ZERO))
    assert _refuses(_PlainBytearray(ZERO))


def test_other_refusals_unchanged():
    assert _refuses(ZERO[:63])          # short secret window
    assert _refuses("0" * 64)           # not a buffer
    try:
        merge_accs([True] * 8, ZERO, 0)  # bool accumulator
    except ValueError:
        pass
    else:
        raise AssertionError("bool accumulator accepted")


if __name__ == "__main__":
    checks = [v for k, v in sorted(globals().items())
              if k.startswith("test_")]
    for check in checks:
        check()
        print("PASS", check.__name__)
    print("%d checks passed" % len(checks))
    sys.exit(0)
