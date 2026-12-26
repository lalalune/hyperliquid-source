#!/usr/bin/env python3
"""RE-001 #3920: compile two dex-registry asset setting writers and compare them with node #115 0x448d090 and 0x448c930."""
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
V = "u64, asset_settings::AssetSetting"
HASH = ("<indexmap::map::IndexMap<%s>>::hash::<u64>" % V, 0x47172C0)
ENTRY = ("<indexmap::map::core::IndexMapCore<%s>>::entry" % V, 0x3ED6200)
INSERT = ("<indexmap::map::core::RefMut<%s>>::insert_unique" % V, 0x3EC87B0)
REMOVE = ("<indexmap::map::core::entry::OccupiedEntry<%s>>::swap_remove_entry" % V, 0x4718320)
BOUNDS = ("core::panicking::panic_bounds_check", 0x64DF620)
THREE, ONE, LOCATION = 0x459608, 0x4592B0, 0x648BDB8
# Object field offset, ELF relocation type, check, built symbol (None: compiler data), node #115 destination.
FUNCS = [
    dict(key="set_mode", symbol="<asset_settings::PerpDex>::set_mode", start=0x448D090, end=0x448D1EF,
         slot=0x64E6C28, callers=[0x2913F8A, 0x50D3D5A, 0x50D476A],
         sites=[(60, 4, "call") + HASH, (79, 4, "call") + ENTRY, (149, 4, "call") + INSERT,
                (251, 2, "const", None, THREE), (291, 2, "const", None, ONE), (316, 4, "call") + REMOVE,
                (341, 2, "location", None, LOCATION), (347, 9, "got") + BOUNDS]),
    dict(key="set", symbol="<asset_settings::PerpDex>::set", start=0x448C930, end=0x448CAC4,
         slot=0x64E7C18, callers=[0x2C4316E, 0x55A355E, 0x55A442E],
         sites=[(71, 4, "call") + HASH, (88, 4, "call") + ENTRY, (157, 4, "call") + INSERT,
                (344, 2, "const", None, ONE), (367, 4, "call") + REMOVE,
                (394, 2, "location", None, LOCATION), (400, 9, "got") + BOUNDS]),
]


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def demangle(names):
    out = subprocess.run(["c++filt", "-i"], input="\n".join(names), capture_output=True, text=True, check=True)
    return out.stdout.split("\n")[:len(names)]


def extract(elf, sym):
    """Body bytes and (offset, type, addend, raw name, demangled name, data) for each relocation."""
    idx, pos, size = sym["st_shndx"], sym["st_value"], sym["st_size"]
    body = elf.get_section(idx).data()[pos:pos + size]
    edges = []
    for sec in elf.iter_sections():
        if sec["sh_type"] == "SHT_RELA" and sec["sh_info"] == idx:
            table = elf.get_section(sec["sh_link"])
            for r in sec.iter_relocations():
                if pos <= r["r_offset"] < pos + size:
                    target = table.get_symbol(r["r_info_sym"])
                    name, data = target.name, b""
                    if target["st_info"]["type"] == "STT_SECTION" or name.startswith(".LCPI"):
                        held = elf.get_section(target["st_shndx"])
                        at = target["st_value"] + r["r_addend"] + 4
                        width = 24 if target["st_info"]["type"] == "STT_SECTION" else (held["sh_entsize"] or 8)
                        data = held.data()[at:at + width]
                        name = "data:" + held.name
                    edges.append((r["r_offset"] - pos, r["r_info_type"], r["r_addend"], name, data))
    edges.sort()
    names = demangle([e[3] for e in edges])
    return body, [(o, t, a, n, d, x) for (o, t, a, n, x), d in zip(edges, names)]


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp, CARGO_INCREMENTAL="0",
                   RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps")
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"]
        print("clean", *cmd, flush=True)
        subprocess.run(cmd, check=True, env=env, cwd=HERE)
        found = {}
        for obj in sorted(Path(tmp, "release/deps").glob("asset_settings-*.rcgu.o")):
            data = obj.read_bytes()
            if data[:4] != b"\x7fELF":
                continue
            elf = ELFFile(io.BytesIO(data))
            symtab = elf.get_section_by_name(".symtab")
            funcs = [s for s in symtab.iter_symbols()
                     if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF"]
            for sym, name in zip(funcs, demangle([s.name for s in funcs])):
                for f in FUNCS:
                    if name.split(".llvm.")[0] == f["symbol"]:
                        check(f["key"] not in found, "ambiguous " + f["key"])
                        found[f["key"]] = extract(elf, sym)
        check(sorted(found) == sorted(f["key"] for f in FUNCS), "missing symbol")
        return found


class Target:
    def __init__(self, data):
        self.elf = ELFFile(io.BytesIO(data))
        self.data = data
        self.fdes = {f["start"]: f["end"] for f in eh_frame_records(data)[1]}
        self.dyn = {p: (i, a) for p, i, a in
                    struct.iter_unpack("<QQq", self.elf.get_section_by_name(".rela.dyn").data())}

    def read(self, va, size):
        for seg in self.elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= va and va + size <= seg["p_vaddr"] + seg["p_filesz"]:
                off = seg["p_offset"] + va - seg["p_vaddr"]
                return self.data[off:off + size]
        raise ValueError("unmapped %#x" % va)

    def owner(self, va):
        hits = [(a, b) for a, b in self.fdes.items() if a <= va < b]
        check(len(hits) == 1, "FDE of %#x" % va)
        return hits[0]

    def function(self, f):
        """Captured body plus a fact string for every relocation destination."""
        check(self.fdes.get(f["start"]) == f["end"], "FDE extent " + f["key"])
        body = self.read(f["start"], f["end"] - f["start"])
        facts = {}
        for off, _, how, _, dst in f["sites"]:
            got = f["start"] + off + 4 + struct.unpack_from("<i", body, off)[0]
            check(got == dst, "destination at +%d of %s" % (off, f["key"]))
            if how == "call":
                check(dst in self.fdes, "call target %#x is not an FDE start" % dst)
                facts[off] = "direct call to FDE %#x..%#x" % (dst, self.fdes[dst])
            elif how == "got":
                info, value = self.dyn[dst]
                check(info == 8 and value in self.fdes, "GOT slot %#x" % dst)
                facts[off] = "GOT %#x -> RELATIVE %#x (FDE start)" % (dst, value)
            elif how == "const":
                facts[off] = "constant %#x = %r" % (dst, struct.unpack("<d", self.read(dst, 8))[0])
            else:
                info, value = self.dyn[dst]
                size = struct.unpack("<Q", self.read(dst + 8, 8))[0]
                line, col = struct.unpack("<II", self.read(dst + 16, 8))
                path = self.read(value, size).decode()
                check(info == 8 and path.endswith("/indexmap/src/map/core/entry.rs"), "Location file")
                facts[off] = "Location %#x: %s:%d:%d" % (dst, path, line, col)
        info, value = self.dyn.get(f["slot"], (0, 0))
        check((info, value) == (8, f["start"]), "GOT slot of " + f["key"])
        owners = []
        for caller in f["callers"]:
            call = self.read(caller - 2, 6)
            check(call[:2] == b"\xff\x15" and caller + 4 + struct.unpack_from("<i", call, 2)[0] == f["slot"],
                  "caller %#x" % caller)
            owners.append(self.owner(caller))
        return body, facts, owners


def compare(f, body, edges, captured, target=None):
    check(len(body) == len(captured) == f["end"] - f["start"], "extent")
    check([(o, t) for o, t, *_ in edges] == [(o, t) for o, t, *_ in f["sites"]], "relocation layout")
    mask = set()
    for (off, kind, addend, raw, name, data), (_, _, how, want, dst) in zip(edges, f["sites"]):
        check(addend == -4, "addend at +%d" % off)
        if how == "const":
            check(raw.startswith("data:") and len(data) == 8, "constant at +%d" % off)
            if target is not None:
                check(target.read(dst, 8) == data, "constant bytes at +%d" % off)
        elif how == "location":
            check(raw.startswith("data:") and len(data) == 24, "Location at +%d" % off)
            if target is not None:
                check(target.read(dst + 16, 8) == data[16:], "Location line and column at +%d" % off)
        else:
            check(name == want, "source symbol at +%d: %s" % (off, name))
        check(body[off:off + 4] == bytes(4), "unplaced field")
        mask.update(range(off, off + 4))
    diffs = [i for i in range(len(body)) if body[i] != captured[i]]
    check(set(diffs) <= mask, "difference outside relocation fields")
    return diffs


def controls(f, body, edges, captured, target):
    flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
    swap = lambda i, e: edges[:i] + [e] + edges[i + 1:]
    masked = {o + k for o, *_ in f["sites"] for k in range(4)}
    last = max(i for i in range(len(body)) if i not in masked)
    const = next(i for i, s in enumerate(f["sites"]) if s[2] == "const")
    loc = next(i for i, s in enumerate(f["sites"]) if s[2] == "location")
    lc = edges[loc][5]
    cases = [("opcode +0", flip(body, 0), edges, captured), ("target +100", body, edges, flip(captured, 100)),
             ("target end", body, edges, flip(captured, last)), ("short", body[:-1], edges, captured),
             ("placed", captured, edges, captured), ("missing relocation", body, edges[1:], captured),
             ("other callee", body, swap(0, edges[0][:4] + (REMOVE[0],) + edges[0][5:]), captured),
             ("other constant", body, swap(const, edges[const][:5] + (struct.pack("<d", 2.0),)), captured),
             ("other line", body, swap(loc, edges[loc][:5] + (lc[:16] + struct.pack("<I", 1) + lc[20:],)), captured)]
    for label, b, e, c in cases:
        try:
            compare(f, b, e, c, target)
        except ValueError as exc:
            print("rejected", f["key"], label, "-", exc)
        else:
            raise ValueError("control accepted: %s %s" % (f["key"], label))


EXPECTED_CARGO_LOCK_EXACT = ['# This file is automatically @generated by Cargo.', '# It is not intended for manual editing.', 'version = 4', '', '[[package]]', 'name = "autocfg"', 'version = "1.5.1"', '', '[[package]]', 'name = "cc"', 'version = "1.14.0"', 'dependencies = [', ' "find-msvc-tools",', ' "shlex",', ']', '', '[[package]]', 'name = "chrono"', 'version = "0.4.38"', 'dependencies = [', ' "num-traits",', ']', '', '[[package]]', 'name = "equivalent"', 'version = "1.0.3"', '', '[[package]]', 'name = "find-msvc-tools"', 'version = "0.1.18"', '', '[[package]]', 'name = "hashbrown"', 'version = "0.15.2"', '', '[[package]]', 'name = "indexmap"', 'version = "2.7.1"', 'dependencies = [', ' "equivalent",', ' "hashbrown",', ']', '', '[[package]]', 'name = "libc"', 'version = "0.2.191"', '', '[[package]]', 'name = "node115-dexreg-asset-settings"', 'version = "0.1.0"', 'dependencies = [', ' "chrono",', ' "hashbrown",', ' "indexmap",', ' "tikv-jemallocator",', ']', '', '[[package]]', 'name = "num-traits"', 'version = "0.2.19"', 'dependencies = [', ' "autocfg",', ']', '', '[[package]]', 'name = "shlex"', 'version = "2.0.1"', '', '[[package]]', 'name = "tikv-jemalloc-sys"', 'version = "0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7"', 'dependencies = [', ' "cc",', ' "libc",', ']', '', '[[package]]', 'name = "tikv-jemallocator"', 'version = "0.6.0"', 'dependencies = [', ' "libc",', ' "tikv-jemalloc-sys",', ']', '', '[[patch.unused]]', 'name = "allocator-api2"', 'version = "0.2.22"']

def cargo_lock_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CARGO_LOCK_EXACT else 'Cargo.lock'

EXPECTED_CARGO_TOML_EXACT = ['[package]', 'name = "node115-dexreg-asset-settings"', 'version = "0.1.0"', 'edition = "2021"', 'license = "MIT"', 'publish = false', '', '[[bin]]', 'name = "asset_settings"', 'path = "main.rs"', '', '[dependencies]', 'indexmap = "=2.7.1"', 'hashbrown = { version = "=0.15.2", default-features = false, features = ["inline-more"] }', 'chrono = { version = "=0.4.38", default-features = false, features = ["std"] }', 'tikv-jemallocator = "=0.6.0"', '', '[profile.release]', 'opt-level = 3', 'overflow-checks = true', 'lto = "thin"', '', '[workspace]', '', '[patch.crates-io]', 'chrono = { path = "../../../src/node115-base/vendor/chrono-0.4.38" }', 'num-traits = { path = "../../../src/node-runtime/vendor/num-traits-0.2.19" }', 'autocfg = { path = "../../../src/node-runtime/vendor/autocfg-1.5.1" }', 'equivalent = { path = "../../../src/node115-risk-spot-hold-reserve/vendor/equivalent-1.0.3" }', 'hashbrown = { path = "../../../src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2" }', 'indexmap = { path = "../../../src/node115-risk-spot-hold-reserve/vendor/indexmap-2.7.1" }', 'tikv-jemallocator = { path = "../../../src/node115-risk-spot-keyed-refresh/vendor/tikv-jemallocator-0.6.0" }', 'tikv-jemalloc-sys = { path = "../../../src/node115-risk-spot-keyed-refresh/vendor/tikv-jemalloc-sys-0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7" }', 'libc = { path = "../../../src/net-utils/vendor/libc-0.2.191" }', 'cc = { path = "../../../src/node115-risk-spot-keyed-refresh/vendor/cc-1.14.0" }', 'find-msvc-tools = { path = "../../../src/node115-risk-spot-keyed-refresh/vendor/find-msvc-tools-0.1.18" }', 'shlex = { path = "../../../src/node115-consensus/vendor/shlex-2.0.1" }', 'allocator-api2 = { path = "../RE-001-node115-alt-indexmap-dupkey-visitors/harness/allocator-api2" }']

def cargo_toml_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CARGO_TOML_EXACT else 'Cargo.toml'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if cargo_lock_exact_mismatch(open(_exact_dir / 'Cargo.lock').read().splitlines()):
        raise AssertionError('Cargo.lock exact mismatch')
    if cargo_toml_exact_mismatch(open(_exact_dir / 'Cargo.toml').read().splitlines()):
        raise AssertionError('Cargo.toml exact mismatch')
    check(sys.argv[1:] in ([], ["--write"]), "usage: verify.py [--write]")
    (ROOT / "work").mkdir(exist_ok=True)
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "node digest")
    rust = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    check(rust.startswith("rustc 1.95.0 "), "toolchain")
    print(HERE.name, SHA, rust, "Python", sys.version.split()[0], "pyelftools", elftools.__version__)
    target = Target(data)
    first = build()
    check(first == build(), "two clean builds differ")
    records, bodies = [], b""
    for f in FUNCS:
        captured, facts, owners = target.function(f)
        body, edges = first[f["key"]]
        diffs = compare(f, body, edges, captured, target)
        controls(f, body, edges, captured, target)
        print(f["key"], "object", body.hex())
        print(f["key"], "target", captured.hex())
        bodies += body
        records.append(dict(key=f["key"], component="dex-registry", start=f["start"], end=f["end"], symbol=f["symbol"],
                            source_sha256=sha(body), target_body_sha256=sha(captured),
                            raw_equal=len(body) - len(diffs), non_relocation_equal=len(body) - 4 * len(edges),
                            differing_offsets=diffs, got_slot=f["slot"], callers=f["callers"],
                            caller_fdes=[list(o) for o in owners],
                            relocations=[dict(offset=o, width=4, kind=t, addend=a) for o, t, a, *_ in edges],
                            bindings=[dict(offset=e[0], source=e[4] if s[3] else "compiler data, %d bytes" % len(e[5]),
                                           target=facts[e[0]]) for e, s in zip(edges, f["sites"])],
                            data_hex={str(e[0]): e[5].hex() for e, s in zip(edges, f["sites"]) if s[3] is None}))
    text = json.dumps(dict(target_sha256=SHA, functions=records), indent=2) + "\n"
    print(text, end="")
    for name, content in [("body.bin", bodies), ("records.json", text.encode())]:
        if "--write" in sys.argv:
            (HERE / name).write_bytes(content)
        check((HERE / name).read_bytes() == content, "stale " + name)
    for r in records:
        print("%s: %d/%d raw equal, %d/%d outside relocation fields" % (
            r["key"], r["raw_equal"], r["end"] - r["start"], r["non_relocation_equal"], r["non_relocation_equal"]))


if __name__ == "__main__":
    main()
