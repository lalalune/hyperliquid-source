"""Static exact-string refusal for tools/rot13_factory_115.py.

The refusal formatted the rejected spec with %r, invoking its
__repr__: a raising repr replaced the SpecError with its own
exception, and any repr side effect ran on the refusal path.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from rot13_factory_115 import SpecError, parse_block_size  # noqa: E402


class _Evil:
    calls = 0

    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")


class _EvilStr(str):
    calls = 0

    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")


def test_non_string_spec_refuses_statically():
    for bad in (_Evil(), _EvilStr("ROT13:16")):
        type(bad).calls = 0
        try:
            parse_block_size(bad)
        except SpecError:
            pass
        else:
            raise AssertionError("non-exact spec did not raise")
        assert type(bad).calls == 0


def test_well_formed_specs_unchanged():
    assert parse_block_size("ROT13") == 32
    assert parse_block_size("ROT13:16") == 16
    assert parse_block_size("x:1K") == 1024
