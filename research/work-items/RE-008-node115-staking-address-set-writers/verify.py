#!/usr/bin/env python3
"""Rebuild harness/ and compare two complete #115 address-set writers.

Uses the verifier of RE-008-node115-staking-lock-and-debit-identity. The harness needs a
cargo build because the match depends on which codegen unit each library function lands in.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_lock_and_debit", HERE.parent / "RE-008-node115-staking-lock-and-debit-identity/verify.py")
v = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v)
base, require = v.base, v.require
PC32, PLT32, GOTPCREL = v.PC32, v.PLT32, v.GOTPCREL
HOST = "harness/host/src/lib.rs"
TRIPLE = "x86_64-unknown-linux-gnu"
MALLOC, HANDLE_ERROR, ADD_OVERFLOW, TO_HEX = 0x64DF480, 0x64DF498, 0x64DF520, 0x64E4D08
NEXT, STR_OWNED, STR_BORROWED = 0x37C5980, 0x41C6610, 0x41C6110


def plan(array_len, first_str, end):
    return [
        (0x9B, PLT32, "write_array_len", array_len, "write the array header"),
        (0xC1, GOTPCREL, "_rjem_malloc", MALLOC, "allocate the counting buffer"),
        (0x12D, GOTPCREL, "to_hex_raw", TO_HEX, "load the hex writer"),
        (0x144, PLT32, "4next", NEXT, "tree iterator step"),
        (0x18B, PLT32, "write_str", first_str, "write to the serializer's writer"),
        (0x1CE, PLT32, "write_str", STR_OWNED, "write to the counting buffer"),
        (0x1FE, PLT32, "3end", end, "finish the sequence"),
        (0x258, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release the counting buffer, error"),
        (0x274, PC32, "", 0x6481FF8, "location of the overflow panic"),
        (0x27A, GOTPCREL, "panic_const_add_overflow", ADD_OVERFLOW, "element count overflow"),
        (0x28C, GOTPCREL, "handle_error", HANDLE_ERROR, "allocation failure"),
        (0x2A8, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release the counting buffer, unwinding"),
        (0x2B0, PLT32, "_Unwind_Resume", v.UNWIND, "resume unwinding")]


v.HERE = HERE
v.UNITS = {HOST: 4}
v.OPCODES = {PC32: [b"\x48\x8d\x3d"], PLT32: [b"\xe8"], GOTPCREL: [b"\xff\x15", b"\x48\x8b\x1d"]}
v.FUNCTIONS = {
    "write_set_owned": (HOST, "", 0x41516C0, 0x4151974, plan(0x3D50540, STR_OWNED, 0x41ACD70)),
    "write_set_borrowed": (HOST, "", 0x41730D0, 0x4173384, plan(0x3D50270, STR_BORROWED, 0x41ACEA0)),
}
v.CALLEES = {(name, at): size for name, sizes in {
    "write_set_owned": {0x9B: 291, 0x144: 534, 0x18B: 532, 0x1CE: 532, 0x1FE: 298},
    "write_set_borrowed": {0x9B: 713, 0x144: 534, 0x1CE: 532},
}.items() for at, size in sizes.items()}
INLINE = ("        #[inline]\n        fn serialize", "        fn serialize")
BUFFER = ("let mut b = [0u8; 2 + 2 * $len];\n            impl_serde", "let mut b = [0u8; 4 + 2 * $len];\n            impl_serde")
v.SOURCE_CONTROLS = [
    ("write_set_owned", *INLINE), ("write_set_borrowed", *INLINE),
    ("write_set_owned", *BUFFER), ("write_set_borrowed", *BUFFER),
    ("write_set_owned", "        let _ = Unk(x).serialize(&mut a);\n", ""),
    ("write_set_borrowed", "        let _ = rmp_serde::encode::write(&mut w, &Unk(x + 1));\n", ""),
]


class Object(base.Object):
    """Object whose section-relative calls carry the name of the local function they reach."""

    def function(self, name):
        found = super().function(name)
        if not found:
            return None
        code, _ = found
        row = next(s for s in self.symbols if s[0] == name and s[1] == 2 and s[2])
        named = []
        for head in self.heads:
            if head[1] != 4 or head[7] != row[2]:
                continue
            for at, info, addend in v.struct.iter_unpack("<QQq", self.body(head)):
                symbol = self.symbols[info >> 32]
                label = symbol[0]
                if symbol[1] == 3:
                    label = next((s[0] for s in self.symbols if s[1] == 2 and s[2] == symbol[2]
                                  and s[3] == symbol[3] + addend + 4), "")
                    addend = -4
                named.append((at - row[3], info & 0xFFFFFFFF, addend, label))
        return code, sorted(r for r in named if 0 <= r[0] < len(code))


_lock, _folder, _count = threading.Lock(), tempfile.TemporaryDirectory(), [0]


def objects(source, units=None, target="shared"):
    """Build a copy of the harness around one host source. The final link is skipped."""
    with _lock:
        root = Path(_folder.name)
        tree = root / "harness"
        if not tree.exists():
            shutil.copytree(HERE / "harness", tree, ignore=shutil.ignore_patterns("target"))
            # Cargo hashes absolute paths of crates outside the workspace, and rustc orders codegen
            # units by names that hold the hash. Vendored copies inside keep every checkout equal.
            manifest, text = tree / "Cargo.toml", ""
            for line in (HERE / "harness/Cargo.toml").read_text(encoding="utf-8").splitlines():
                if "../../../../" in line:
                    path = line.split('"')[1]
                    crate = Path(path).name
                    shutil.copytree(HERE / "harness" / path, tree / "vendor" / crate)
                    line = line.replace(path, f"vendor/{crate}")
                text += line + "\n"
            manifest.write_text(text, encoding="utf-8")
        (tree / "host/src/lib.rs").write_text(source, encoding="utf-8")
        deps = root / target / TRIPLE / "release/deps"
        for old in deps.glob("*address_set_*"):
            old.unlink()
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", TRIPLE],
                       cwd=tree, check=True, capture_output=True, text=True,
                       env={**os.environ, "CARGO_INCREMENTAL": "0", "SWEEP_UNITS": str(units or v.UNITS[HOST]),
                            "RUSTC_WRAPPER": str(tree / "units.sh"), "CARGO_TARGET_DIR": str(root / target)})
        return [Object(p.read_bytes()) for p in sorted(deps.glob("address_set_bin-*.address_set_host-*.rcgu.o"))]


def writers(group):
    """The set writers by content: both call the hex writer and the tree iterator."""
    found = {}
    for o in group:
        for symbol, kind, section, *_ in o.symbols:
            if kind != 2 or not section or "collect_seq" not in symbol:
                continue
            code, relocations = o.function(symbol)
            names = [r[3] for r in relocations]
            if any("to_hex_raw" in n for n in names) and any("btree" in n and "4next" in n for n in names):
                strings = {n for n in names if "write_str" in n}
                name = "write_set_owned" if len(strings) == 1 else "write_set_borrowed"
                require(name not in found, f"one definition of {name}")
                found[name] = o, symbol, code, relocations
    return found


def built(name, units=None, target="shared"):
    source = (HERE / name).read_text(encoding="utf-8") if isinstance(name, str) else name[1]
    group = objects(source, units, target)
    result = {}
    for key, (o, symbol, code, relocations) in writers(group).items():
        callees = {}
        for at, _, _, callee in relocations:
            if (key, at) in v.CALLEES:
                bodies = {h[0]: h[1] for h in (x.function(callee) for x in group) if h}
                require(len(bodies) == 1, f"one callee body for {callee}")
                callees[at] = next(iter(bodies.items()))
        result[key] = code, relocations, v.frame(o, symbol), callees
    return result


def build_all():
    """Every call uses its own target directory, so two calls are two clean builds."""
    _count[0] += 1
    return built(HOST, target=f"clean{_count[0]}")


def source_control(node, control):
    """After an edit, no function of the whole build may match the target."""
    name, before, after = control
    _, _, start, end, _ = v.FUNCTIONS[name]
    source = (HERE / HOST).read_text(encoding="utf-8")
    require(source.count(before) == 1, f"control anchor {before!r}")
    target = node.read(start, end - start)
    for o in objects(source.replace(before, after)):
        for symbol, kind, section, _, size in o.symbols:
            if kind == 2 and section and size == end - start:
                code, relocations = o.function(symbol)
                require(not v.compare(code, target, v.masks(relocations))["relocation_qualified"],
                        f"source control survived: {after!r}")


v.built, v.build_all, v.source_control = built, build_all, source_control

if __name__ == "__main__":
    v.main()
