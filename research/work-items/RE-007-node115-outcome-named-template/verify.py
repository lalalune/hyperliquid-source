#!/usr/bin/env python3
"""RE-007 #3920: compile the named outcome template check and compare it with node #115 0x448e650 (component exchange)."""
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
T = "outcome_named::tpl::Template"
SEARCH_TREE = ("<alloc::collections::btree::node::NodeRef<alloc::collections::btree::node::marker::Immut, "
               "alloc::string::String, %s, alloc::collections::btree::node::marker::LeafOrInternal>>"
               "::search_tree::<alloc::string::String>" % T, 0x35BEE20)
BSEARCH = ("<alloc::collections::vec_deque::VecDeque<(alloc::string::String, %s)>>::binary_search_by::"
           "<<node115_base::l1_map::L1Map<alloc::string::String, %s>>::get::{closure#0}>" % (T, T), 0x455C510)
DROP = ("core::ptr::drop_in_place::<outcome_named::DexError>", 0x44E0810)
CHECK = ("outcome_named::tpl::check", 0x4491D50)
EXPAND = ("outcome_named::tpl::expand", 0x4491460)
BUILD = ("outcome_named::tpl::build", 0x44917E0)
ID = b"invalid template id"
PARENT = b"named outcome template does not have the question template as parent"
LONG = b"name too long"
# Object field offset, ELF relocation type, check, built symbol (or expected string), node 115 destination.
SITES = [(64, 4, "call") + SEARCH_TREE, (101, 4, "call") + BSEARCH, (171, 2, "str", ID, 0x7D06AF),
         (199, 4, "call") + DROP, (234, 9, "import", "bcmp", 0x64DF9F8), (254, 2, "str", PARENT, 0x7D2598),
         (352, 2, "str", ID, 0x7D06AF), (395, 4, "call") + CHECK, (422, 4, "call") + EXPAND,
         (449, 9, "got", "_rjem_sdallocx", 0x64DF4A0), (470, 4, "call") + BUILD, (555, 2, "str", LONG, 0x7D26D2)]
FUNCS = [
    dict(key="named", symbol="outcome_named::tpl::named", start=0x448E650, end=0x448E890,
         slot=0x64E7DD8, callers=[0x2C5B0DC, 0x37C1779, 0x55D160C, 0x55D376C], sites=SITES),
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
                    held = elf.get_section(target["st_shndx"]) if target["st_shndx"] != "SHN_UNDEF" else None
                    if target["st_info"]["type"] == "STT_SECTION" and held["sh_flags"] & 4:
                        # A call into a local function section names the function at the field target.
                        hits = [s.name for s in table.iter_symbols() if s["st_shndx"] == target["st_shndx"]
                                and s["st_info"]["type"] == "STT_FUNC" and s["st_value"] == r["r_addend"] + 4]
                        check(len(hits) == 1, "section call target")
                        name = hits[0]
                    elif target["st_info"]["type"] == "STT_SECTION" or name.startswith(".LCPI"):
                        at = target["st_value"] + r["r_addend"] + 4
                        width = 96 if target["st_info"]["type"] == "STT_SECTION" else (held["sh_entsize"] or 8)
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
        subprocess.run(cmd, check=True, env=env, cwd=HERE, stderr=subprocess.DEVNULL)
        found = {}
        for obj in sorted(Path(tmp, "release/deps").glob("outcome_named-*.rcgu.o")):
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
        for off, _, how, want, dst in f["sites"]:
            got = f["start"] + off + 4 + struct.unpack_from("<i", body, off)[0]
            check(got == dst, "destination at +%d of %s" % (off, f["key"]))
            if how == "call":
                check(dst in self.fdes, "call target %#x is not an FDE start" % dst)
                facts[off] = "direct call to FDE %#x..%#x" % (dst, self.fdes[dst])
            elif how == "import":
                info, _ = self.dyn[dst]
                dynsym = self.elf.get_section_by_name(".dynsym")
                check(info & 0xFFFFFFFF == 6 and dynsym.get_symbol(info >> 32).name == want, want + " GOT slot")
                facts[off] = "GOT %#x -> GLOB_DAT %s" % (dst, want)
            elif how == "got":
                info, value = self.dyn[dst]
                check(info == 8 and value in self.fdes, "GOT slot %#x" % dst)
                facts[off] = "GOT %#x -> RELATIVE %#x (FDE start)" % (dst, value)
            elif how == "str":
                check(self.read(dst, len(want)) == want, "string at %#x" % dst)
                facts[off] = "string %#x: %s" % (dst, want.decode())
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
        if how == "str":
            check(raw.startswith("data:") and data[:len(want)] == want, "string at +%d" % off)
            if target is not None:
                check(target.read(dst, len(want)) == want, "target string at +%d" % off)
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
    cases = [("opcode +0", flip(body, 0), edges, captured), ("target +100", body, edges, flip(captured, 100)),
             ("target end", body, edges, flip(captured, last)), ("short", body[:-1], edges, captured),
             ("placed", captured, edges, captured), ("missing relocation", body, edges[1:], captured),
             ("other callee", body, swap(0, edges[0][:4] + (DROP[0],) + edges[0][5:]), captured),
             ("other import", body, swap(4, edges[4][:4] + ("memcmp",) + edges[4][5:]), captured),
             ("swapped calls", body, swap(7, edges[7][:4] + (EXPAND[0],) + edges[7][5:]), captured),
             ("other string", body, swap(2, edges[2][:5] + (LONG + bytes(11),)), captured)]
    for label, b, e, c in cases:
        try:
            compare(f, b, e, c, target)
        except ValueError as exc:
            print("rejected", f["key"], label, "-", exc)
        else:
            raise ValueError("control accepted: %s %s" % (f["key"], label))


def main():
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
        records.append(dict(key=f["key"], component="exchange", start=f["start"], end=f["end"], symbol=f["symbol"],
                            source_sha256=sha(body), target_body_sha256=sha(captured),
                            raw_equal=len(body) - len(diffs), non_relocation_equal=len(body) - 4 * len(edges),
                            differing_offsets=diffs, got_slot=f["slot"], callers=f["callers"],
                            caller_fdes=[list(o) for o in owners],
                            relocations=[dict(offset=o, width=4, kind=t, addend=a) for o, t, a, *_ in edges],
                            bindings=[dict(offset=e[0], source=e[4] if s[2] != "str" else "string literal %r" % s[3].decode(),
                                           target=facts[e[0]]) for e, s in zip(edges, f["sites"])],
                            data_hex={}))
    text = json.dumps(dict(target_sha256=SHA, functions=records), indent=2, sort_keys=True) + "\n"
    print(text, end="")
    for name, content in [("body.bin", bodies), ("records.json", text.encode())]:
        if "--write" in sys.argv:
            (HERE / name).write_bytes(content)
        check((HERE / name).read_bytes() == content, "stale " + name)
    for r in records:
        print("%s: %d/%d raw equal, %d/%d outside relocation fields" % (
            r["key"], r["raw_equal"], r["end"] - r["start"], r["non_relocation_equal"], r["non_relocation_equal"]))


if __name__ == "__main__":
    if sys.argv[1:] == ["--edges"]:
        for k, (body, edges) in build().items():
            print(k, len(body))
            for e in edges:
                print(e[0], e[1], e[2], e[4], e[5][:24].hex())
    else:
        main()
