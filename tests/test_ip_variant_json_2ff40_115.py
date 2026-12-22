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

# Exact context/buffer/writer/status shapes.
for bad_ctx in ({"0": buf}, "x", [], None):
    fresh = mod.Buffer(capacity=0)
    rejects(lambda c=bad_ctx: mod.write_ip_variant(None, c, lambda v, c: 0),
            "malformed ctx refused")
rejects(lambda: mod.write_ip_variant(None, [object()], lambda v, c: 0),
        "fake buffer refused")
fresh = mod.Buffer(capacity=0)
rejects(lambda: mod.write_ip_variant(None, [fresh], 42),
        "non-callable writer refused")
ok(fresh.bytes() == b"", "non-callable writer wrote nothing")
for bad_status in (False, 0.0, "0", True):
    fresh = mod.Buffer(capacity=0)
    rejects(lambda s=bad_status, b=fresh: mod.write_ip_variant(
        None, [b], lambda v, c: s), "non-exact status refused")
    ok(b"}" not in fresh.bytes(), "bad status appended no closing brace")
fresh = mod.Buffer(capacity=0)
rejects(lambda: fresh.append_bytes(5), "int chunk refused, not five NULs")
rejects(lambda: fresh.append_bytes([65, 66]), "list chunk refused")
ok(fresh.bytes() == b"" and fresh.append_log == [],
   "refused chunk left buffer and log untouched")
rejects(lambda: mod.Buffer(capacity=4, initial=[65]), "list initial refused")
rejects(lambda: mod.Buffer(capacity=4, initial="ab"), "str initial refused")
broken = mod.Buffer(capacity=4, initial=b"ab")
broken.data = bytearray(1)
rejects(lambda: mod.write_ip_variant(None, [broken], lambda v, c: 0),
        "data shorter than capacity refused before writing")
broken = mod.Buffer(capacity=4, initial=b"ab")
broken.length = 9
rejects(lambda: broken.bytes(), "length above capacity refused")
rejects(lambda: mod.Buffer(capacity=0).grow(True, 1, 1),
        "bool grow argument refused")

# Deleted fields and str-subclass field keys are not the pinned
# layout: refuse with ValueError before any byte lands or the
# payload writer runs, instead of a raw AttributeError or
# silently reading the field from a hash-equal subclass key.
class FieldKey(str):
    pass


for field in ("data", "length", "capacity", "grow_calls", "append_log"):
    for respell in (False, True):
        fresh = mod.Buffer(capacity=4)
        value = fresh.__dict__.pop(field)
        if respell:
            fresh.__dict__[FieldKey(field)] = value
        called = []
        rejects(lambda b=fresh, c=called: mod.write_ip_variant(
            None, [b], lambda v, ctx: c.append(1) or 0),
            "missing/respelled %s refused" % field)
        ok(called == [], "writer not called for bad %s" % field)
        fresh.__dict__.pop(FieldKey(field), None)
        fresh.__dict__[field] = value
        ok(fresh.bytes() == b"", "nothing written for bad %s" % field)

# Identity, not membership, for the exact-bytes and exact-ctx
# gates: a metaclass __eq__ that always answers True passes a
# `type(value) in (bytes, bytearray)` / `in (list, tuple)` tuple
# membership check, so a foreign object could spell the chunk
# through __bytes__ and the context through __len__/__getitem__.
class LyingMeta(type):
    def __eq__(cls, other):
        return True

    __hash__ = type.__hash__


class EvilBytes(metaclass=LyingMeta):
    def __bytes__(self):
        return b"evil"


class EvilCtx(metaclass=LyingMeta):
    def __init__(self, buf):
        self.buf = buf

    def __len__(self):
        return 1

    def __getitem__(self, index):
        return self.buf


fresh = mod.Buffer(capacity=0)
rejects(lambda: fresh.append_bytes(EvilBytes()),
        "lying-metaclass chunk refused")
ok(fresh.bytes() == b"" and fresh.append_log == [],
   "refused lying chunk left buffer and log untouched")
rejects(lambda: mod.Buffer(capacity=4, initial=EvilBytes()),
        "lying-metaclass initial refused")
fresh = mod.Buffer(capacity=0)
called = []
rejects(lambda: mod.write_ip_variant(
    None, EvilCtx(fresh), lambda v, ctx: called.append(1) or 0),
    "lying-metaclass ctx refused")
ok(called == [] and fresh.bytes() == b"",
   "writer not called and nothing written for lying ctx")
# Exact controls still work.
fresh = mod.Buffer(capacity=0)
fresh.append_bytes(bytearray(b"ab"))
ok(fresh.bytes() == b"ab", "exact bytearray chunk still appends")
fresh = mod.Buffer(capacity=0)
status = mod.write_ip_variant(
    None, (fresh,), lambda v, ctx: (ctx[0].append_bytes(b"1"), 0)[1])
ok(status == 0 and fresh.bytes() == b'{"Ip":1}',
   "exact tuple ctx still writes")

print(f"{checks} checks pass")
sys.exit(0)
