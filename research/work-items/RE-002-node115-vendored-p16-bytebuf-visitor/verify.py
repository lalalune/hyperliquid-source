"""RE-002 vendored-crates p16: rebuild serde_bytes ByteBufVisitor::{visit_bytes, visit_str,
visit_seq x2} for rmp_serde and compare them with node #115 FDEs 0x3f47580, 0x3f47980, 0x3f475f0 and 0x3f47770. Usage: verify.py [--write]. MIT licensed."""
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
VISITOR = "<serde_bytes::bytebuf::ByteBufVisitor as serde_core::de::Visitor>::"
FUNCS = [(0x3F47580, 0x3F475EB, VISITOR + "visit_bytes::<rmp_serde::decode::Error>"),
         (0x3F47980, 0x3F479F0, VISITOR + "visit_str::<rmp_serde::decode::Error>"),
         (0x3F475F0, 0x3F4776B, VISITOR + "visit_seq::<serde_core::de::value::SeqDeserializer<core::iter::adapters::copied::"
          "Copied<core::slice::iter::Iter<u8>>, rmp_serde::decode::Error>>"),
         (0x3F47770, 0x3F47980, VISITOR + "visit_seq::<&mut rmp_serde::decode::SeqAccess<rmp_serde::decode::ReadRefReader<[u8]>, "
          "rmp_serde::config::DefaultConfig>>")]
CALLER_FDE = (0x333C8C0, 0x333D08D)
CALLER_SYMBOL = "<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<serde_bytes::bytebuf::ByteBufVisitor>"
GOTPCRELX = 9
PC32, PLT32 = 2, 4
KINDS = (GOTPCRELX, PC32, PLT32)


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def demangle(names):
    out = subprocess.run(["c++filt", "-i"], input="\n".join(names), capture_output=True, text=True, check=True)
    return out.stdout.split("\n")[:len(names)]


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp, CARGO_INCREMENTAL="0",
                   RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps -Cllvm-args=-import-instr-limit=70")
        for k in ("CARGO_ENCODED_RUSTFLAGS", "RUSTC_BOOTSTRAP"):
            env.pop(k, None)
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet"]
        print("clean", *cmd, flush=True)
        res = subprocess.run(cmd, env=env, cwd=HERE, capture_output=True, text=True)
        check(res.returncode == 0, "build failed: " + res.stderr[-2000:])
        want = {f[2]: None for f in FUNCS}
        callers = 0
        for obj in sorted(Path(tmp, "release/deps").glob("p16b-*.p16l-*.rcgu.o")):
            data = obj.read_bytes()
            if data[:4] != b"\x7fELF":
                continue
            elf = ELFFile(io.BytesIO(data))
            funcs = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                     if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF"]
            for sym, name in zip(funcs, demangle([s.name for s in funcs])):
                if name in want:
                    check(want[name] is None, "duplicate " + name)
                    want[name] = extract(elf, funcs, sym)
                callers += name == CALLER_SYMBOL
        check(all(v is not None for v in want.values()), "missing function")
        check(callers == 1, "the any_inner caller instance is missing")
        return want


def extract(elf, funcs, sym):
    idx, pos, size = sym["st_shndx"], sym["st_value"], sym["st_size"]
    body = elf.get_section(idx).data()[pos:pos + size]
    edges = []
    for sec in elf.iter_sections():
        if sec["sh_type"] == "SHT_RELA" and sec["sh_info"] == idx:
            table = elf.get_section(sec["sh_link"])
            for r in sec.iter_relocations():
                if pos <= r["r_offset"] < pos + size:
                    edges.append((r["r_offset"] - pos, r["r_info_type"], r["r_addend"],
                                  table.get_symbol(r["r_info_sym"]).name))
    edges.sort()
    return body, [(o, t, a, d) for (o, t, a, _), d in zip(edges, demangle([e[3] for e in edges]))]


class Target:
    def __init__(self, data):
        self.data = data
        self.elf = ELFFile(io.BytesIO(data))
        self.fdes = {f["start"]: f["end"] for f in eh_frame_records(data)[1]}
        self.relative = {}
        self.imports = {}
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

    def destination(self, start, body, off, kind=GOTPCRELX, addend=-4):
        if kind != GOTPCRELX:
            return "direct %#x" % (start + off - addend + struct.unpack_from("<i", body, off)[0])
        slot = start + off + 4 + struct.unpack_from("<i", body, off)[0]
        if slot in self.relative:
            return "GOT %#x -> %#x" % (slot, self.relative[slot])
        if slot in self.imports:
            return "GOT %#x -> import %s" % (slot, self.imports[slot])
        raise ValueError("relocation field at +%d does not name a GOT slot" % off)

    def calls_from_caller(self):
        start, end = CALLER_FDE
        check(self.fdes.get(start) == end, "caller FDE extent")
        code = self.read(start, end - start)
        out = []
        for i in range(len(code) - 4):
            if code[i] == 0xE8:
                out.append(start + i + 5 + struct.unpack_from("<i", code, i + 1)[0])
        return out


def compare(body, edges, captured):
    check(len(body) == len(captured), "extent")
    mask = set()
    for off, kind, addend, _ in edges:
        check(kind in KINDS and (kind == PC32 or addend == -4), "relocation kind at +%d" % off)
        check(body[off:off + 4] == bytes(4), "unplaced field")
        mask.update(range(off, off + 4))
    diffs = [i for i in range(len(body)) if body[i] != captured[i]]
    check(set(diffs) <= mask, "difference outside relocation fields")
    return diffs, mask


def controls(built, captured):
    flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
    (b0, e0), (b1, e1) = built[:2]
    t0, t1 = captured[:2]
    cases = [("opcode +0", flip(b0, 0), e0, t0), ("target +20", b0, e0, flip(t0, 20)),
             ("target +3", b1, e1, flip(t1, 3)), ("short", b0[:-1], e0, t0),
             ("swapped bodies", b0, e0, t1), ("missing relocations", b0, [], t0),
             ("R_X86_64_64 kind", b1, [(o, 1, a, n) for o, k, a, n in e1], t1)]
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
    calls = tgt.calls_from_caller()
    captured = [tgt.body(s, e) for s, e, _ in FUNCS]
    controls([first[n] for _, _, n in FUNCS], captured)
    records, blob, bindings = [], b"", {}
    for (start, end, name), cap in zip(FUNCS, captured):
        body, edges = first[name]
        diffs, mask = compare(body, edges, cap)
        check(start in calls, "no direct call from the any_inner caller to %#x" % start)
        rel = []
        for off, kind, addend, sym in edges:
            dest = tgt.destination(start, cap, off, kind, addend)
            check(bindings.setdefault(sym, dest) == dest, "symbol %s bound to two slots" % sym)
            rel.append(dict(offset=off, type=kind, addend=addend, width=4, source=sym, target=dest))
        records.append(dict(start=start, end=end, symbol=name, offset=len(blob), length=len(body),
                            body_sha256=sha(body), target_body_sha256=sha(cap),
                            raw_equal_bytes=len(body) - len(diffs), outside_relocation_bytes=len(body) - len(mask),
                            outside_relocation_equal=len(body) - len(mask), differing_offsets=diffs,
                            calls_from=[hex(CALLER_FDE[0]), calls.count(start)], relocations=rel))
        blob += body
        print("%#x %s %d B: %d raw equal, %d/%d outside relocation fields equal" % (
            start, name, len(body), len(body) - len(diffs), len(body) - len(mask), len(body) - len(mask)))
    doc = dict(target_sha256=SHA, toolchain=rust, caller=dict(fde=[hex(x) for x in CALLER_FDE], source=CALLER_SYMBOL),
               windows=records)
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    for fname, content in [("bodies.bin", blob), ("records.json", text.encode())]:
        if "--write" in sys.argv:
            (HERE / fname).write_bytes(content)
        check((HERE / fname).read_bytes() == content, "stale " + fname)
    print("ok", len(records), "windows", len(blob), "bytes")


if __name__ == "__main__":
    main()
