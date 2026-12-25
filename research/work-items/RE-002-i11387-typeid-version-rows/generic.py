"""TypeId of an ADT with type arguments and a repr flag; extends typeid.py of RE-002-i11389-typeid-lockfile-graph.

`fingerprint` is what a type contributes when it is an argument of another type; the TypeId is one more hash of it.
"""
import struct
from cargo_metadata import sip13_128
from typeid import child, q, stable_crate_id

ERASED = "lifetime"


def argument(a):
    """A type argument (fingerprint), or ERASED for a lifetime, which rustc erases before it hashes."""
    return b"\x00\x06" if a == ERASED else b"\x01" + q(a[0]) + q(a[1])


def fingerprint(crate, metadata, item, args=()):
    root = stable_crate_id(crate, metadata)

    def walk(path):
        here = root
        for part in filter(None, path.split("::")):
            here = child(here, 5, part)
        return here
    this, is_enum = walk(item["path"]), item.get("enum", False)
    out = q(root) + q(this) + q(len(item["variants"]))
    for index, (name, ctor, fields) in enumerate(item["variants"]):
        variant = child(this, 5, name) if is_enum else this
        out += q(root) + q(variant)
        out += b"\x01" + bytes([ctor == "const"]) + q(root) + q(child(variant, 10)) if ctor else b"\x00"
        out += q(len(name)) + name.encode() + b"\x01" + struct.pack("<I", index) + q(len(fields))
        for field, scope in fields:
            out += q(root) + q(child(variant, 6, field)) + q(len(field)) + field.encode()
            out += b"\x00" if scope is None else b"\x01" + q(root) + q(walk(scope))
            out += b"\x01\x00"
        out += bytes([0, item.get("fields_non_exhaustive", False)])   # not tainted; #[non_exhaustive] on a struct
    flags = 1 if is_enum else 4 | (8 if item["variants"][0][1] else 0)
    if item.get("non_exhaustive"):
        flags |= 1 << 8
    # repr: no int, align or pack; the flag byte (1 = repr(C), 4 = repr(transparent)); not scalable; layout seed
    out += struct.pack("<H", flags) + bytes([0, 0, 0, item.get("repr", 0), 0]) + q(3 * root + this)
    generics = sip13_128(q(len(args)) + b"".join(map(argument, args)))
    return sip13_128(b"\x05" + b"".join(map(q, sip13_128(out) + generics)))


def type_id(crate, metadata, item, args=()):
    return b"".join(map(q, sip13_128(b"".join(map(q, fingerprint(crate, metadata, item, args))))))
