"""Recompute the TypeId rustc 1.95.0 gives a non-generic struct or enum, without running rustc.

TypeId = H(Ty::Adt(definition fingerprint, no arguments)). The fingerprint hashes the definition only: paths, field
names, visibility and flags. Field types are not part of it. H is the SipHash-1-3-128 of cargo_metadata.py, and rustc
keeps the low word where it needs 64 bits (cargo's own metadata uses 3 * low + high).
"""
import struct
from cargo_metadata import MASK, sip13_128

RELEASE = "1.95.0 (59807616e 2026-04-14)"


def q(value):
    return struct.pack("<Q", value & MASK)


def stable_crate_id(crate, metadata):
    data = crate.encode() + b"\xff" + b"metadata" + q(16) + metadata.encode() + b"lib" + RELEASE.encode()
    return sip13_128(data)[0]


def child(parent, kind, name=None):
    """Local DefPath hash. kind: 5 type namespace (module, type, variant), 6 field, 10 constructor."""
    return sip13_128(q(parent) + bytes([kind]) + (name.encode() + b"\xff" if name else b"") + bytes(4))[0]


def type_id(crate, metadata, item):
    """item: {path, enum?, non_exhaustive?, variants: [[name, ctor, [[field, visibility], ...]], ...]}.

    ctor: "" (braces), "fn" (tuple) or "const" (unit). visibility: null for `pub`, else the module path it is limited to.
    """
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
            out += b"\x01\x00"                              # safety, no default value
        out += b"\x00\x00"                                  # not tainted, variant flags
    flags = 1 if is_enum else 4 | (8 if item["variants"][0][1] else 0)
    if item.get("non_exhaustive"):
        flags |= 1 << 8
    out += struct.pack("<H", flags) + bytes(5) + q(3 * root + this)   # repr defaults and layout seed
    empty = sip13_128(q(0))
    ty = sip13_128(b"\x05" + b"".join(map(q, sip13_128(out) + empty)))
    return b"".join(map(q, sip13_128(b"".join(map(q, ty)))))
