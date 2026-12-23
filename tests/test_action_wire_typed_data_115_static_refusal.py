"""Static refusals for tools/action_wire_typed_data_115.py.

solidity_type/encode_type formatted the rejected value with %r,
invoking its __repr__: a raising repr replaced the Reject with
its own exception, and any repr side effect ran on the refusal
path.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

class _Evil:
    calls = 0
    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")

class _EvilInt(int):
    calls = 0
    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")

def _refuses(fn, exc):
    _Evil.calls = 0
    _EvilInt.calls = 0
    try:
        fn()
    except exc:
        pass
    else:
        raise AssertionError("malformed value was not refused")
    assert _Evil.calls == 0 and _EvilInt.calls == 0

from action_wire_typed_data_115 import (  # noqa: E402
    TAG_BASE, Reject, encode_type, solidity_type)


def test_bad_type_word_and_payload_refuse_statically():
    _refuses(lambda: solidity_type(_Evil(), 0), Reject)
    _refuses(lambda: solidity_type(_EvilInt(TAG_BASE), 0), Reject)
    _refuses(lambda: solidity_type(TAG_BASE + 3, _Evil()), Reject)
    _refuses(lambda: solidity_type(TAG_BASE + 7, _EvilInt(32)), Reject)


def test_bad_encode_inputs_refuse_statically():
    _refuses(lambda: encode_type(_Evil(), []), Reject)
    _refuses(lambda: encode_type(b"T", _Evil()), Reject)
    _refuses(lambda: encode_type(b"T", [_Evil()]), Reject)
    _refuses(lambda: encode_type(b"T", [(_Evil(), TAG_BASE, 0)]), Reject)


def test_well_formed_unchanged():
    assert solidity_type(TAG_BASE + 0, 0) == "address"
    assert solidity_type(TAG_BASE + 3, 256) == "uint256"
    assert solidity_type(TAG_BASE + 7, 32) == "bytes32"
    assert encode_type(b"T", [(b"x", TAG_BASE + 0, 0)]) == b"T(address x)"
