#!/usr/bin/env python3
"""RE-007 #3916: build the FundingTracker constructor (node #115 0x44d9510) and compare it with node #115."""
import hashlib
import io
import json
import os
import re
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
from byte_progress import relaxation_bytes  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

CRATE = ROOT / "src/node115-risk-funding-tracker-new"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
F = dict(key="funding_tracker_new", symbol="<risk_funding_tracker_new::FundingTracker>::new",
         start=0x44D9510, end=0x44D98C9, got_callers=[0x446A6E4])
STD_KEYS = "<std::hash::random::RandomState>::new::KEYS::{K#0}::{closure#1}::__RUST_STD_INTERNAL_VAL"
BIND = {
    "<std::sys::thread_local::native::lazy::Storage<core::cell::Cell<(u64, u64)>, !>>::get_or_init_slow::"
    "<<std::hash::random::RandomState>::new::KEYS::__rust_std_internal_init_fn>": ("call", 0x3F11000),
    "core::ptr::drop_in_place::<risk_funding_tracker_new::SeqMap<risk_funding_tracker_new::Perp, risk_funding_tracker_new::Ntl>>":
        ("call", 0x44DEC40),
    "<alloc::collections::btree::map::BTreeMap<risk_funding_tracker_new::Perp, alloc::collections::btree::set_val::SetValZST> "
    "as core::ops::drop::Drop>::drop": ("call", 0x392E0B0),
    "core::ptr::drop_in_place::<risk_funding_tracker_new::L1Map<risk_funding_tracker_new::Perp, alloc::vec::Vec<f64>>>":
        ("call", 0x44DD6E0),
    "_Unwind_Resume": ("plt", "_Unwind_Resume"),
    "core::panicking::panic_in_cleanup": ("got", 0x1680CAB),
}
EMPTY_GROUP = b"\xff" * 16  # hashbrown Group::static_empty(), the ctrl bytes of an unallocated table
TLS_OFFSET = -0x450  # thread-pointer offset of the std RandomState KEYS slot in node 115


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def demangle(names):
    out = subprocess.run(["c++filt", "-i"], input="\n".join(names), capture_output=True, text=True, check=True)
    return [re.sub(r"\[[0-9a-f]+\]", "", n).split(".llvm.")[0] for n in out.stdout.split("\n")[:len(names)]]


def extract(elf, sym):
    """Body bytes and (offset, type, addend, source name, data) for each relocation."""
    idx, pos, size = sym["st_shndx"], sym["st_value"], sym["st_size"]
    body = elf.get_section(idx).data()[pos:pos + size]
    raw = []
    for sec in elf.iter_sections():
        if sec["sh_type"] == "SHT_RELA" and sec["sh_info"] == idx:
            table = elf.get_section(sec["sh_link"])
            for r in sec.iter_relocations():
                if pos <= r["r_offset"] < pos + size:
                    t = table.get_symbol(r["r_info_sym"])
                    name, data = t.name, b""
                    if t["st_info"]["type"] == "STT_SECTION":
                        held = elf.get_section(t["st_shndx"])
                        if held.name.startswith(".text."):
                            name = held.name[len(".text."):]
                        else:
                            check(held.name.startswith(".data.rel.ro..Lanon."), "data section " + held.name)
                            name, data = "data:" + held.name.split("..")[0], empty_table(elf, held, t["st_shndx"])
                    raw.append((r["r_offset"] - pos, r["r_info_type"], r["r_addend"], name, data))
    raw.sort()
    names = demangle([e[3] for e in raw])
    return body, [(o, t, a, x if x.startswith("data:") else n, d) for (o, t, a, x, d), n in zip(raw, names)]


def empty_table(elf, held, idx):
    """The 32-byte RawTable constant: ctrl pointer to a 16-byte group of 0xff, then three zero words."""
    data = held.data()
    check(len(data) == 32 and data == bytes(32), "empty table constant")
    rels = []
    for sec in elf.iter_sections():
        if sec["sh_type"] == "SHT_RELA" and sec["sh_info"] == idx:
            table = elf.get_section(sec["sh_link"])
            for r in sec.iter_relocations():
                t = table.get_symbol(r["r_info_sym"])
                g = elf.get_section(t["st_shndx"]).data()
                at = t["st_value"] + r["r_addend"]
                rels.append((r["r_offset"], r["r_info_type"], g[at:at + 16]))
    check(rels == [(0, 1, EMPTY_GROUP)], "empty table relocation %r" % rels)
    return data


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp, CARGO_INCREMENTAL="0",
                   RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps")
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"]
        print("clean", *cmd, flush=True)
        subprocess.run(cmd, check=True, env=env, cwd=CRATE, stderr=subprocess.DEVNULL)
        found = []
        for obj in sorted(Path(tmp, "release/deps").glob("risk_funding_tracker_new-*.rcgu.o")):
            data = obj.read_bytes()
            if data[:4] != b"\x7fELF":
                continue
            elf = ELFFile(io.BytesIO(data))
            funcs = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                     if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF"]
            for s, name in zip(funcs, demangle([s.name for s in funcs])):
                if name == F["symbol"]:
                    found.append(extract(elf, s))
        check(len(found) == 1, "constructor objects: %d" % len(found))
        linked = linked_site(Path(tmp, "release/risk_funding_tracker_new"), found[0])
        return found[0], linked


def linked_site(path, built):
    """The three bytes before the KEYS field in the linked build: the linker rewrites the GOTTPOFF load the same way."""
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    syms = [s for s in elf.get_section_by_name(".symtab").iter_symbols() if s["st_info"]["type"] == "STT_FUNC"]
    hit = [s for s, n in zip(syms, demangle([s.name for s in syms])) if n == F["symbol"]]
    check(len(hit) == 1 and hit[0]["st_size"] == len(built[0]), "linked constructor")
    text = elf.get_section(hit[0]["st_shndx"])
    off = hit[0]["st_value"] - text["sh_addr"]
    body = text.data()[off:off + hit[0]["st_size"]]
    tls = [e[0] for e in built[1] if e[1] == 22]
    check(len(tls) == 1, "one GOTTPOFF field")
    return body[tls[0] - 3:tls[0]]


class Target:
    def __init__(self, data):
        self.elf = ELFFile(io.BytesIO(data))
        self.data = data
        self.fdes = {f["start"]: f["end"] for f in eh_frame_records(data)[1]}
        rela = self.elf.get_section_by_name(".rela.dyn")
        dynsym = self.elf.get_section(rela["sh_link"])
        self.dyn = {r["r_offset"]: (r["r_info_type"], r["r_addend"],
                                    dynsym.get_symbol(r["r_info_sym"]).name if r["r_info_sym"] else "")
                    for r in rela.iter_relocations()}
        plt = self.elf.get_section_by_name(".rela.plt")
        self.jump = {r["r_offset"]: (r["r_info_type"], self.elf.get_section(plt["sh_link"]).get_symbol(r["r_info_sym"]).name)
                     for r in plt.iter_relocations()}
        text = self.elf.get_section_by_name(".plt")
        self.plt = (text["sh_addr"], text["sh_addr"] + text["sh_size"])

    def read(self, va, size):
        for seg in self.elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= va and va + size <= seg["p_vaddr"] + seg["p_filesz"]:
                off = seg["p_offset"] + va - seg["p_vaddr"]
                return self.data[off:off + size]
        raise ValueError("unmapped %x" % va)

    def owner(self, va):
        hits = [(a, b) for a, b in self.fdes.items() if a <= va < b]
        check(len(hits) == 1, "FDE of %x" % va)
        return hits[0]

    def function(self, f):
        check(self.fdes.get(f["start"]) == f["end"], "FDE extent " + f["key"])
        body = self.read(f["start"], f["end"] - f["start"])
        owners = []
        for site in f["got_callers"]:
            call = self.read(site, 6)
            check(call[:2] == b"\xff\x15", "indirect call at %x" % site)
            slot = site + 6 + struct.unpack_from("<i", call, 2)[0]
            check(self.dyn.get(slot, (0, 0, ""))[:2] == (8, f["start"]), "GOT slot %x of caller %x" % (slot, site))
            owners.append(self.owner(site))
        return body, owners

    def fact(self, f, body, edge):
        off, kind, addend, name, data = edge
        if kind == 22:
            check(name == STD_KEYS, "TLS symbol at +%d" % off)
            tp = struct.unpack_from("<i", body, off)[0]
            check(tp == TLS_OFFSET, "TLS offset at +%d" % off)
            return "TLS tp%+d (std RandomState KEYS; local-exec after gottpoff-ie-le)" % tp
        dst = f["start"] + off + 4 + struct.unpack_from("<i", body, off)[0]
        if name.startswith("data:"):
            check(kind == 2 and addend in (-4, 12), "data relocation at +%d" % off)
            base = dst - (addend + 4)
            check(self.read(base, 32) == data, "empty table bytes at %x" % base)
            check(self.dyn.get(base, (0,))[0] == 8 and base + 8 not in self.dyn, "empty table slot %x" % base)
            group = self.dyn[base][1]
            check(self.read(group, 16) == EMPTY_GROUP, "empty group at %x" % group)
            return "empty RawTable %x+%d (ctrl RELATIVE -> %x, 16 x 0xff)" % (base, addend + 4, group)
        check(addend == -4, "addend at +%d" % off)
        check(name in BIND, "unbound source symbol %s" % name)
        how, want = BIND[name]
        if how == "call":
            check(kind == 4 and dst == want and dst in self.fdes, "call at +%d" % off)
            return "direct call to FDE %x..%x" % (dst, self.fdes[dst])
        if how == "plt":
            stub = self.read(dst, 6)
            check(kind == 4 and self.plt[0] <= dst < self.plt[1] and stub[:2] == b"\xff\x25", "PLT stub at +%d" % off)
            slot = dst + 6 + struct.unpack_from("<i", stub, 2)[0]
            check(self.jump.get(slot) == (7, want), "PLT slot %x" % slot)
            return "PLT stub %x -> GOT %x JUMP_SLOT %s" % (dst, slot, want)
        check(kind == 9 and dst in self.dyn, "GOT relocation at +%d" % off)
        typ, add, _ = self.dyn[dst]
        check(typ == 8 and add == want and want in self.fdes, "GOT slot %x" % dst)
        return "GOT %x -> RELATIVE %x (FDE start)" % (dst, want)


def compare(f, body, edges, captured, target):
    check(len(body) == len(captured) == f["end"] - f["start"], "extent")
    mask, relaxed, facts = set(), set(), {}
    for edge in edges:
        off = edge[0]
        check(body[off:off + 4] == bytes(4), "unplaced field at +%d" % off)
        if edge[1] == 22:
            rw = relaxation_bytes(body, captured, off, 22, "gottpoff-ie-le")
            check(rw is not None, "gottpoff-ie-le relaxation at +%d" % off)
            relaxed |= rw
        facts[off] = target.fact(f, captured, edge)
        mask.update(range(off, off + 4))
    diffs = [i for i in range(len(body)) if body[i] != captured[i]]
    rest = sorted(set(diffs) - mask - relaxed)
    check(rest == [], "difference outside relocation fields: %s" % [hex(i) for i in rest])
    return diffs, facts, sorted(relaxed)


def controls(f, body, edges, captured, target):
    flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
    swap = lambda i, e: edges[:i] + [e] + edges[i + 1:]
    masked = {e[0] + k for e in edges for k in range(4)}
    last = max(i for i in range(len(body)) if i not in masked)
    tls = next(i for i, e in enumerate(edges) if e[1] == 22)
    call = next(i for i, e in enumerate(edges) if e[1] == 4)
    callee = next(n for n, (how, _) in BIND.items() if how == "call" and n != edges[call][3])
    at = edges[tls][0]
    cases = [("opcode +0", flip(body, 0), edges, captured), ("target +100", body, edges, flip(captured, 100)),
             ("target end", body, edges, flip(captured, last)), ("short", body[:-1], edges, captured),
             ("missing relocation", body, edges[1:], captured),
             ("other callee", body, swap(call, edges[call][:3] + (callee, b"")), captured),
             ("TLS register changed", body, edges, flip(captured, at - 1)),
             ("TLS offset", body, edges, captured[:at] + bytes([captured[at] ^ 8]) + captured[at + 1:]),
             ("TLS symbol", body, swap(tls, edges[tls][:3] + ("other_tls", b"")), captured)]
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
    (body, edges), linked = first
    captured, owners = target.function(F)
    diffs, facts, relaxed = compare(F, body, edges, captured, target)
    at = next(e[0] for e in edges if e[1] == 22)
    check(linked == captured[at - 3:at], "linked build relaxes the KEYS load as node 115 does")
    print("bytes before the KEYS field: object", body[at - 3:at].hex(), "linked build", linked.hex(),
          "node", captured[at - 3:at].hex())
    controls(F, body, edges, captured, target)
    print(F["key"], "object", body.hex())
    print(F["key"], "target", captured.hex())
    n = len(body)
    relocs = []
    for o, t, a, *_ in edges:
        r = {"offset": o, "width": 4, "kind": t, "addend": a, "start": F["start"], "end": F["end"],
             "source_offset": 0, "source_body_sha256": sha(body)}
        if t == 22:
            r["relaxation"] = "gottpoff-ie-le"
        relocs.append(r)
    record = dict(key=F["key"], component="risk", start=F["start"], end=F["end"], symbol=F["symbol"],
                  source_sha256=sha(body), target_body_sha256=sha(captured),
                  raw_equal=n - len(diffs), non_relocation_equal=n - 4 * len(edges) - len(relaxed),
                  differing_offsets=diffs, relaxed_offsets=relaxed, got_callers=F["got_callers"],
                  caller_fdes=[list(o) for o in owners], relocations=relocs,
                  bindings=[dict(offset=e[0], source=e[3], target=facts[e[0]]) for e in edges])
    text = json.dumps(dict(target_sha256=SHA, functions=[record]), indent=2, sort_keys=True) + "\n"
    print(text, end="")
    for name, content in [("body.bin", body), ("records.json", text.encode())]:
        if "--write" in sys.argv:
            (HERE / name).write_bytes(content)
        check((HERE / name).read_bytes() == content, "stale " + name)
    print("%s: %d/%d raw equal; %d/%d outside %d relocation fields and the 3-byte gottpoff-ie-le rewrite" % (
        F["key"], record["raw_equal"], n, record["non_relocation_equal"], n - 4 * len(edges) - len(relaxed), len(edges)))


if __name__ == "__main__":
    main()
