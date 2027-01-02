"""RE-002 i3912: rebuild alloy-primitives 1.7.3 <FixedBytes<N> as Deserialize>::deserialize (N = 256, 20, 8) for
&mut serde_json::Deserializer<StrRead> with Rust 1.95.0 and compare them with node #115 FDEs 0x3d41860, 0x3d41ee0
and 0x3d42560. The FixedBytes<32> instance of the same reader (0x3d411c0..0x3d4185c) is registered by
RE-001-node115-foundation-block-hash-reader; here it is only the negative control (body against a neighbour).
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

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BIN = 'alloy_codecs'
CARGO = ['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--quiet']
RUSTFLAGS = '-Csymbol-mangling-version=v0 -Clink-arg=-Wl,--emit-relocs'
def de(n):
    return ('<alloy_primitives::bits::fixed::FixedBytes<%d> as serde_core::de::Deserialize>::deserialize::'
            '<&mut serde_json::de::Deserializer<serde_json::read::StrRead>>' % n)


SEQ = de(256)
FUNCS = [(0x3D41860, 0x3D41EDA, SEQ), (0x3D41EE0, 0x3D42552, de(20)), (0x3D42560, 0x3D42BD3, de(8))]
NEIGHBOUR = (0x3D411C0, 0x3D4185C)
PC_KINDS = (2, 4)
GOT_KINDS = (9, 41, 42)


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def demangle(names):
    out = subprocess.run(["c++filt", "-i"], input="\n".join(names), capture_output=True, text=True, check=True)
    lines = out.stdout.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    check(len(lines) == len(names), "c++filt returned %d lines for %d names" % (len(lines), len(names)))
    return [re.sub(r"\[[0-9a-f]{16}\]", "", n) for n in lines]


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
            plt = [x.name for x in self.elf.iter_sections() if x.name.startswith(".plt") and x["sh_addr"] <= dest < x["sh_addr"] + x["sh_size"]]
            if plt:
                return "%#x (%s)" % (dest, plt[0])
            check(dest in self.fdes, "direct destination %#x is not an FDE start" % dest)
            return "%#x" % dest
        if dest in self.relative:
            return "GOT %#x -> %#x" % (dest, self.relative[dest])
        if dest in self.imports:
            return "GOT %#x -> import %s" % (dest, self.imports[dest])
        raise ValueError("relocation field at +%d does not name a GOT slot" % off)

    def direct_calls(self, starts):
        """Direct E8 calls into each start anywhere in .text (counted, not attributed)."""
        sec = self.elf.get_section_by_name(".text")
        code, base = sec.data(), sec["sh_addr"]
        want = set(starts)
        out = {s: 0 for s in starts}
        pos = code.find(b"\xe8")
        while pos != -1 and pos + 5 <= len(code):
            dest = base + pos + 5 + struct.unpack_from("<i", code, pos + 1)[0]
            if dest in want:
                out[dest] += 1
            pos = code.find(b"\xe8", pos + 1)
        return out


def compare(body, edges, captured):
    check(len(body) == len(captured), "extent")
    mask = set()
    for off, kind, addend, name in edges:
        # A call to a local function names the .text section symbol, so its addend is the section offset - 4.
        local = kind in PC_KINDS and name.startswith(".text+")
        check(kind in PC_KINDS + GOT_KINDS and (addend == -4 or kind == 2 or local), "relocation kind at +%d" % off)
        check(not mask & set(range(off, off + 4)), "overlapping fields")
        mask.update(range(off, off + 4))
    diffs = [i for i in range(len(body)) if body[i] != captured[i]]
    check(set(diffs) <= mask, "difference outside relocation fields at %s" % sorted(set(diffs) - mask)[:4])
    return diffs, mask


def controls(body, edges, captured, caller):
    flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
    cases = [("opcode +0", flip(body, 0), edges, captured), ("target +100", body, edges, flip(captured, 100)),
             ("target +3", body, edges, flip(captured, 3)), ("short", body[:-1], edges, captured),
             ("body against the FixedBytes<32> neighbour", body, edges, caller),
             ("missing relocations", body, [], captured), ("wrong addend", body, [(o, k, 0, n) for o, k, a, n in edges], captured)]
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
    calls = tgt.direct_calls([s for s, _, _ in FUNCS])
    print("direct calls", ", ".join("%#x: %d" % kv for kv in sorted(calls.items())))
    captured = [tgt.body(s, e) for s, e, _ in FUNCS]
    controls(*first[SEQ], captured[0], tgt.read(NEIGHBOUR[0], len(captured[0])))
    records, blob, bindings = [], b"", {}
    for (start, end, name), cap in zip(FUNCS, captured):
        body, edges = first[name]
        diffs, mask = compare(body, edges, cap)
        check(calls[start] > 0, "no direct call to %#x" % start)
        rel = []
        for off, kind, addend, sym in edges:
            dest = tgt.destination(start, cap, off, kind)
            check(bindings.setdefault(sym, dest) == dest, "symbol %s bound to two destinations" % sym)
            rel.append(dict(offset=off, type=kind, addend=addend, width=4, source=sym, target=dest))
        records.append(dict(start=start, end=end, symbol=name, direct_calls=calls[start], offset=len(blob), length=len(body),
                            body_sha256=sha(body), target_body_sha256=sha(cap),
                            raw_equal_bytes=len(body) - len(diffs), outside_relocation_bytes=len(body) - len(mask),
                            outside_relocation_equal=len(body) - len(mask), differing_offsets=diffs, relocations=rel))
        blob += body
        print("%#x %d B: %d raw equal, %d/%d outside %d relocation fields equal" % (
            start, len(body), len(body) - len(diffs), len(body) - len(mask), len(body) - len(mask), len(edges)))
        for r in rel:
            print("   +%d type %d %s -> %s" % (r["offset"], r["type"], r["source"][:120], r["target"]))
    doc = dict(target_sha256=SHA, toolchain=rust, rustflags=RUSTFLAGS, windows=records)
    text = json.dumps(doc, indent=1) + "\n"
    for fname, content in [("bodies.bin", blob), ("records.json", text.encode())]:
        if "--write" in sys.argv:
            (HERE / fname).write_bytes(content)
        check((HERE / fname).read_bytes() == content, "stale " + fname)
    print("ok", len(records), "windows", len(blob), "bytes")


if __name__ == "__main__":
    main()
