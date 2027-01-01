"""RE-002 vendored-crates p16: rebuild five indexmap 2.10.0 IndexMapCore::retain_in_order instances with Rust 1.95.0
and compare them with node #115 FDEs 0x3ed2e10, 0x3ed3100, 0x3ed33f0, 0x3ed36d0 and 0x3ed39c0.
Usage: verify.py [--write]. MIT licensed."""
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
from fde_extents import eh_frame_records  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BIN = "hl_l1s_agerase_bin"
CARGO = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet"]
RUSTFLAGS = "-Csymbol-mangling-version=v0 -Clink-arg=-Wl,--emit-relocs"
CORE = "<indexmap::map::core::IndexMapCore<%s>>::retain_in_order::<<indexmap::map::IndexMap<%s>>::retain<%s>::{closure#0}>"
TC = "hl_l1s_agerase_l1::agent_tracker::"
U = "hl_l1s_agerase_l1::User"
KV = dict(pending=U + ", alloc::collections::btree::set::BTreeSet<(" + U + ", chrono::naive::datetime::NaiveDateTime)>",
          agents=U + ", alloc::vec::Vec<" + TC + "Agent>", nonces=U + ", " + TC + "NonceSet",
          grants=U + ", " + TC + "Grant", links=U + ", " + U)
FUNCS = [(0x3ED2E10, 0x3ED30F9, CORE % (KV["pending"], KV["pending"], "<" + TC + "Tracker>::expired_agents::{closure#0}")),
         (0x3ED3100, 0x3ED33E9, CORE % (KV["agents"], KV["agents"], TC + "sweep_agents::{closure#0}")),
         (0x3ED33F0, 0x3ED36C9, CORE % (KV["nonces"], KV["nonces"], TC + "sweep_nonces::{closure#0}")),
         (0x3ED36D0, 0x3ED39B9, CORE % (KV["grants"], KV["grants"], TC + "sweep_grants::{closure#0}")),
         (0x3ED39C0, 0x3ED3CA9, CORE % (KV["links"], KV["links"], TC + "sweep_links::{closure#0}"))]
CALLERS = [(0x3BE7FC0, 0x3BE8654), (0x3BE8660, 0x3BE8984)]
PC_KINDS = (2, 4)
GOT_KINDS = (9, 41, 42)


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def demangle(names):
    out = subprocess.run(["c++filt", "-i"], input="\n".join(names), capture_output=True, text=True, check=True)
    return [re.sub(r"\[[0-9a-f]{16}\]", "", n) for n in out.stdout.split("\n")[:len(names)]]


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp, CARGO_INCREMENTAL="0", RUSTFLAGS=RUSTFLAGS)
        for k in ("CARGO_ENCODED_RUSTFLAGS", "RUSTC_BOOTSTRAP"):
            env.pop(k, None)
        print("clean RUSTFLAGS=%r" % RUSTFLAGS, *CARGO, flush=True)
        res = subprocess.run(CARGO, env=env, cwd=HERE / "harness", capture_output=True, text=True)
        check(res.returncode == 0, "build failed: " + res.stderr[-2000:])
        return extract((Path(tmp) / "release" / BIN).read_bytes())


def extract(data):
    elf = ELFFile(io.BytesIO(data))
    syms = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF" and s["st_size"]]
    names = demangle([s.name for s in syms])
    want = {f[2]: None for f in FUNCS}
    text = elf.get_section_by_name(".text")
    rela = elf.get_section_by_name(".rela.text")
    check(rela is not None, "no .rela.text: --emit-relocs missing")
    table = elf.get_section(rela["sh_link"])
    allrel = sorted((r["r_offset"], r["r_info_type"], r["r_addend"], r["r_info_sym"]) for r in rela.iter_relocations())
    for sym, name in zip(syms, names):
        if name not in want:
            continue
        check(want[name] is None, "duplicate " + name)
        va, size = sym["st_value"], sym["st_size"]
        body = text.data()[va - text["sh_addr"]:va - text["sh_addr"] + size]
        edges = [(o - va, t, a, symname(elf, table, s, a)) for o, t, a, s in allrel if va <= o < va + size]
        dn = demangle([e[3] for e in edges])
        want[name] = (body, [(o, t, a, d) for (o, t, a, _), d in zip(edges, dn)])
    check(all(v is not None for v in want.values()), "missing: " + ", ".join(k for k, v in want.items() if v is None))
    return want


def symname(elf, table, index, addend):
    sym = table.get_symbol(index)
    if sym.name:
        return sym.name
    check(sym["st_info"]["type"] == "STT_SECTION", "unnamed non-section symbol")
    return "%s%+d" % (elf.get_section(sym["st_shndx"]).name, addend + 4)


class Target:
    def __init__(self, data):
        self.data = data
        self.elf = ELFFile(io.BytesIO(data))
        self.fdes = {f["start"]: f["end"] for f in eh_frame_records(data)[1]}
        self.relative, self.imports = {}, {}
        dynsym = self.elf.get_section_by_name(".dynsym")
        for r in self.elf.get_section_by_name(".rela.dyn").iter_relocations():
            if r["r_info_type"] == 8:
                self.relative[r["r_offset"]] = r["r_addend"]
            elif r["r_info_sym"]:
                self.imports[r["r_offset"]] = dynsym.get_symbol(r["r_info_sym"]).name

    def read(self, va, size):
        sec = self.elf.get_section_by_name(".text")
        off = va - sec["sh_addr"]
        check(0 <= off <= sec.data_size - size, "section bounds")
        return self.data[sec["sh_offset"] + off:sec["sh_offset"] + off + size]

    def body(self, start, end):
        check(self.fdes.get(start) == end, "FDE extent %#x" % start)
        return self.read(start, end - start)

    def destination(self, start, body, off, kind):
        dest = start + off + 4 + struct.unpack_from("<i", body, off)[0]
        if kind == 2:
            sec = [x.name for x in self.elf.iter_sections() if x["sh_addr"] <= dest < x["sh_addr"] + x["sh_size"]]
            check(sec, "PC32 destination %#x outside sections" % dest)
            return "%#x (%s)" % (dest, sec[0])
        if kind in PC_KINDS:
            check(dest in self.fdes, "direct destination %#x is not an FDE start" % dest)
            return "%#x" % dest
        if dest in self.relative:
            return "GOT %#x -> %#x" % (dest, self.relative[dest])
        if dest in self.imports:
            return "GOT %#x -> import %s" % (dest, self.imports[dest])
        raise ValueError("relocation field at +%d does not name a GOT slot" % off)

    def direct_calls(self):
        out = []
        for start, end in CALLERS:
            check(self.fdes.get(start) == end, "caller FDE extent %#x" % start)
            code = self.read(start, end - start)
            out += [start + i + 5 + struct.unpack_from("<i", code, i + 1)[0] for i in range(len(code) - 4) if code[i] == 0xE8]
        return out


def compare(body, edges, captured):
    check(len(body) == len(captured), "extent")
    mask = set()
    for off, kind, addend, _ in edges:
        check(kind in PC_KINDS + GOT_KINDS and (addend == -4 or kind == 2), "relocation kind at +%d" % off)
        check(not mask & set(range(off, off + 4)), "overlapping fields")
        mask.update(range(off, off + 4))
    diffs = [i for i in range(len(body)) if body[i] != captured[i]]
    check(set(diffs) <= mask, "difference outside relocation fields at %s" % sorted(set(diffs) - mask)[:4])
    return diffs, mask


def controls(built, captured):
    flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
    (b0, e0), (b1, e1) = built[0], built[2]
    t0, t1 = captured[0], captured[2]
    cases = [("opcode +0", flip(b0, 0), e0, t0), ("target +100", b0, e0, flip(t0, 100)),
             ("target +3", b1, e1, flip(t1, 3)), ("short", b0[:-1], e0, t0),
             ("0x3ed2e10 body against 0x3ed3100", b0, e0, captured[1]),
             ("missing relocations", b0, [], t0), ("wrong addend", b1, [(o, k, 0, n) for o, k, a, n in e1], t1)]
    for label, b, e, c in cases:
        try:
            compare(b, e, c)
        except ValueError as exc:
            print("rejected", label, "-", exc)
        else:
            raise ValueError("control accepted: " + label)


def main():
    check(sys.argv[1:] in ([], ["--write"]), "usage: verify.py [--write]")
    (ROOT / "work").mkdir(exist_ok=True)
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "node digest")
    rust = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    check(rust.startswith("rustc 1.95.0 "), "toolchain")
    print(HERE.name, SHA, rust, "Python", sys.version.split()[0], "pyelftools", elftools.__version__)
    tgt = Target(data)
    first = build()
    check(first == build(), "two clean builds differ")
    calls = tgt.direct_calls()
    captured = [tgt.body(s, e) for s, e, _ in FUNCS]
    controls([first[n] for _, _, n in FUNCS], captured)
    records, blob, bindings = [], b"", {}
    for (start, end, name), cap in zip(FUNCS, captured):
        body, edges = first[name]
        diffs, mask = compare(body, edges, cap)
        check(calls.count(start) == 1, "expected one direct call to %#x from the sweep callers" % start)
        rel = []
        for off, kind, addend, sym in edges:
            dest = tgt.destination(start, cap, off, kind)
            if "::retain_mut::" not in sym:
                check(bindings.setdefault(sym, dest) == dest, "symbol %s bound to two destinations" % sym)
            rel.append(dict(offset=off, type=kind, addend=addend, width=4, source=sym, target=dest))
        records.append(dict(start=start, end=end, symbol=name, offset=len(blob), length=len(body),
                            body_sha256=sha(body), target_body_sha256=sha(cap),
                            raw_equal_bytes=len(body) - len(diffs), outside_relocation_bytes=len(body) - len(mask),
                            outside_relocation_equal=len(body) - len(mask), differing_offsets=diffs, relocations=rel))
        blob += body
        print("%#x %d B: %d raw equal, %d/%d outside %d relocation fields equal" % (
            start, len(body), len(body) - len(diffs), len(body) - len(mask), len(body) - len(mask), len(edges)))
        for r in rel:
            print("   +%d type %d %s -> %s" % (r["offset"], r["type"], r["source"][:120], r["target"]))
    doc = dict(target_sha256=SHA, toolchain=rust, rustflags=RUSTFLAGS, windows=records)
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    for fname, content in [("bodies.bin", blob), ("records.json", text.encode())]:
        if "--write" in sys.argv:
            (HERE / fname).write_bytes(content)
        check((HERE / fname).read_bytes() == content, "stale " + fname)
    print("ok", len(records), "windows", len(blob), "bytes")


if __name__ == "__main__":
    main()
