#!/usr/bin/env python3
"""Regression tests: _qword must require an exact int (native qword field)."""
import importlib.util
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "ip_variant_json_2ff40_115", ROOT / "tools" / "ip_variant_json_2ff40_115.py"
)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

checks = 0


def ok(cond, label):
    global checks
    checks += 1
    if not cond:
        raise AssertionError(label)


def rejects(fn, label):
    global checks
    checks += 1
    try:
        fn()
    except ValueError:
        return
    raise AssertionError(label)


class PlainSubclass(int):
    pass


class EvilSubclass(int):
    def __and__(self, other):
        return 999


# Exact ints keep native qword width/sign behaviour.
ok(mod._qword("capacity", 0) == 0, "zero")
ok(mod._qword("capacity", 4) == 4, "small")
ok(mod._qword("capacity", -1) == (1 << 64) - 1, "negative masks to qword")
ok(mod._qword("capacity", (1 << 64) + 5) == 5, "wide value masks to qword")

# Bool and int subclasses are not exact qword fields.
rejects(lambda: mod._qword("capacity", True), "bool rejected")
rejects(lambda: mod._qword("capacity", PlainSubclass(4)), "plain subclass rejected")
rejects(lambda: mod._qword("capacity", EvilSubclass(4)), "evil __and__ subclass rejected")
rejects(lambda: mod.Buffer(capacity=PlainSubclass(4)), "Buffer subclass capacity rejected")
rejects(lambda: mod._qword("capacity", 4.0), "float rejected")
rejects(lambda: mod._qword("capacity", "4"), "str rejected")

# Normal writer behaviour unchanged.
buf = mod.Buffer(capacity=0)
status = mod.write_ip_variant(
    None, [buf], lambda value, ctx: (ctx[0].append_bytes(b'"1.2.3.4"'), 0)[1]
)
ok(status == 0, "writer status")
ok(buf.bytes() == b'{"Ip":"1.2.3.4"}', "writer output")

print(f"{checks} checks pass")
sys.exit(0)
