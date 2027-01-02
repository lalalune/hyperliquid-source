"""Compiler-only export. Reads the named inputs and ET_REL compiler sections."""
import hashlib
import json
from pathlib import Path

import unwind_compare_115 as u


def sha(b):
    return hashlib.sha256(b).hexdigest()


def check(ok, msg):
    u.require(bool(ok), msg)


def encode(obj):
    return (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode()


def frame(record):
    return {k: v.hex() if isinstance(v, bytes) else list(v) if isinstance(v, tuple) else v
            for k, v in record.items() if k in u.FIELDS}


# Require a unique complete function in each CGU using compiler symbols.
SPEC = {
    "00": {
        "drop": ("ptr58drop_in_place$LT$serde_core..private..content..Content", 445),
        "unexpected": ("content18content_unexpected", 258),
        "map": ("content24MapDeserializer$LT$E$GT$3end", 182),
        "json_owned": ("content28ContentDeserializer$LT$E$GT$12invalid_type", 100),
        "rmp_owned": ("content28ContentDeserializer$LT$E$GT$12invalid_type", 154),
        "json_borrowed": ("content31ContentRefDeserializer$LT$E$GT$12invalid_type", 56)},
    "02": {
        "length": ("de5Error14invalid_length", 93),
        "variant": ("de5Error15unknown_variant", 132),
        "short_drop": ("ptr58drop_in_place$LT$serde_core..private..content..Content", 445),
        "custom": ("decode..Error$u20$as$u20$serde_core..de..Error$GT$6custom", 154)},
    "09": {
        "iter_pair": ("ptr106drop_in_place$LT$$LP$serde_core..private..content..Content", 60),
        "iter_drop": ("ptr58drop_in_place$LT$serde_core..private..content..Content", 445),
        "iterator": ("vec..into_iter..IntoIter", 204)},
    "13": {
        "pair": ("ptr106drop_in_place$LT$$LP$serde_core..private..content..Content", 60),
        "recursive": ("ptr58drop_in_place$LT$serde_core..private..content..Content", 445)},
    "14": {"expect": ("core..fmt..Display$GT$3fmt17h4b073136dc0d8c8a", 16)},
    "core": {"panic": ("16panic_in_cleanup", 20), "usize": ("num3impjNtB9_7Display3fmt", 266)},
    "serde_json": {"json_error": ("serde_json..error..Error$u20$as$u20$serde_core..de..Error$GT$12invalid_type", 94)},
    "jem_abi": {"adapter": ("_rjem_je_sdallocx", 6)},
}


def inputs(root):
    probe = "research/work-items/RE-002-node115-deps-wave-newtypes"
    names = [f"{probe}/{p}" for p in ("Cargo.toml", "Cargo.lock", "jem/Cargo.toml", "src/main.rs")]
    names += ["research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs"]
    names += ["src/node-runtime/vendor/" + p for p in (
        "serde-1.0.229/src/private/de.rs", "serde_core-1.0.229/src/private/content.rs",
        "serde_core-1.0.229/src/de/mod.rs", "serde_json-1.0.154/src/error.rs",
        "rmp-serde-1.3.0/src/decode.rs")]
    return {p: sha((root / p).read_bytes()) for p in names}


def extract(directory, root):
    exports, objects, constants = {}, {}, {}
    for unit, symbols in SPEC.items():
        pattern = (f"deps_newtype-*.deps_newtype.*-cgu.{unit}.rcgu.o" if unit.isdecimal()
                   else f"deps_newtype-*.{unit}-*rcgu.o")
        [p] = sorted(directory.glob(pattern))
        obj = u.Object(p.read_bytes())
        objects[unit] = dict(path=p.name, sha256=sha(obj.data))
        functions = list(obj.functions())
        for role, (token, size) in symbols.items():
            [(names, idx, off, n)] = [r for r in functions
                                      if r[3] == size and any(token in s for s in r[0])]
            [sym] = [s for s in names if token in s]
            raw = obj.section(idx)
            check(off == 0 and len(raw) == n, "whole emitted function")
            fields = []
            for k, (kind, ref, add) in sorted(obj.relocations(idx).items()):
                check(0 <= k <= n-4 and raw[k:k+4] == bytes(4) and add == -4 and kind in (2, 4, 9),
                      "unchanged ET_REL expression")
                symbol = obj.symbol(ref)
                _, _, sec, val, length = obj.syms[ref]
                fields.append([k, kind, add, symbol])
                name = obj.section_name(sec)
                if name.startswith(".rodata._ZN4core3ptr58"):
                    block = obj.section(sec)
                    check(block == bytes(84) and val == 0, "switch section")
                    entries = []
                    for cell, (op, target, factor) in sorted(obj.relocations(sec).items()):
                        _, _, sh, value, _ = obj.syms[target]
                        check(op == 2 and sh == idx and 0 <= value+factor-cell < n, "local switch cell")
                        entries.append([cell, op, value + factor])
                    check([v[0] for v in entries] == list(range(0, 84, 4)), "switch width")
                    constants[role] = dict(symbol=symbol, section=sec, signed_cells=entries)
                elif (role, k) in {("length", 70), ("json_error", 75), ("usize", 20), ("panic", 7)}:
                    check(name.startswith(".rodata"), "rodata witness")
                    block = obj.section(sec)
                    part = block[val:val+length] if length else block[val:]
                    check(part and not obj.relocations(sec), "literal range")
                    constants[role] = dict(symbol=symbol, section=sec, offset=val, raw=part.hex())
            unwind = obj.frame(idx, off)
            check(unwind is not None and unwind["range"] == n, "compiler FDE")
            exports[role] = dict(unit=unit, symbol=sym, section=idx, raw=raw.hex(),
                                 fields=fields, unwind=frame(unwind))
    return dict(toolchain="rustc 1.95.0 Linux x86-64 ThinLTO", objects=objects,
                sources=inputs(root), functions=exports, constants=constants)
