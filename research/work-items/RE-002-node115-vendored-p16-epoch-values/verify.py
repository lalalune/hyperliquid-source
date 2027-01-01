"""RE-002 vendored-crates p16: rebuild the derived serde Serialize of EpochValues<V> { initial_round, round_to_val }
for serde_json PrettyFormatter (two value types) and compare them with node #115 FDEs 0x3be68f0 and 0x3be6b90.
Usage: verify.py [--write]. MIT licensed."""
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
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EV = "<state_serializers::epoch::EpochValues<state_serializers::epoch::%s> as serde_core::ser::Serialize>::serialize::" \
     "<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter>>"
FUNCS = [(0x3BE68F0, 0x3BE6B8D, EV % "V72"), (0x3BE6B90, 0x3BE6E2D, EV % "V24")]
CALLERS = [(0x420AF50, 0x420B19A), (0x420B1A0, 0x420B3EA)]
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
                   RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps")
        for k in ("CARGO_ENCODED_RUSTFLAGS", "RUSTC_BOOTSTRAP"):
            env.pop(k, None)
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet"]
        print("clean", *cmd, flush=True)
        res = subprocess.run(cmd, env=env, cwd=HERE / "harness", capture_output=True, text=True)
        check(res.returncode == 0, "build failed: " + res.stderr[-2000:])
        want = {f[2]: None for f in FUNCS}
        for obj in sorted(Path(tmp, "release/deps").glob("state_serializers_bin-*.state_serializers-*.rcgu.o.rcgu.o")):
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
        check(all(v is not None for v in want.values()), "missing function")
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
                    sy = table.get_symbol(r["r_info_sym"])
                    name = sy.name
                    if sy["st_info"]["type"] == "STT_SECTION":
                        tsec = elf.get_section(sy["st_shndx"])
                        at = r["r_addend"] + 4
                        relocated = {x["sh_info"] for x in elf.iter_sections() if x["sh_type"] == "SHT_RELA"}
                        if sy["st_shndx"] in relocated:
                            name = "section %s%+d" % (tsec.name, r["r_addend"])
                        else:
                            name = "data:" + tsec.data()[at:at + 12].hex()
                    edges.append((r["r_offset"] - pos, r["r_info_type"], r["r_addend"], name))
    edges.sort()
    names = demangle([e[3] for e in edges])
    return body, [(o, t, a, e if e.startswith(("data:", "section ")) else d) for (o, t, a, e), d in zip(edges, names)]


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

    def rodata(self, va, size):
        for seg in self.elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= va and va + size <= seg["p_vaddr"] + seg["p_filesz"]:
                return self.data[seg["p_offset"] + va - seg["p_vaddr"]:seg["p_offset"] + va - seg["p_vaddr"] + size]
        raise ValueError("address %#x not in a loaded segment" % va)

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

    def calls_from(self, fde):
        start, end = fde
        check(self.fdes.get(start) == end, "caller FDE extent")
        code = self.read(start, end - start)
        return [start + i + 5 + struct.unpack_from("<i", code, i + 1)[0] for i in range(len(code) - 4) if code[i] == 0xE8]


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
             ("missing relocations", b0, [], t0),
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
    captured = [tgt.body(s, e) for s, e, _ in FUNCS]
    controls([first[n] for _, _, n in FUNCS], captured)
    records, blob, bindings = [], b"", {}
    for (start, end, name), cap, caller in zip(FUNCS, captured, CALLERS):
        calls = tgt.calls_from(caller)
        body, edges = first[name]
        diffs, mask = compare(body, edges, cap)
        check(calls.count(start) == 1, "no direct call from %#x to %#x" % (caller[0], start))
        rel = []
        for off, kind, addend, sym in edges:
            dest = tgt.destination(start, cap, off, kind, addend)
            if sym.startswith("data:"):
                want = bytes.fromhex(sym[5:])
                at = start + off + 4 + struct.unpack_from("<i", cap, off)[0]
                check(tgt.rodata(at, len(want)) == want, "referenced data differs at +%d" % off)
                dest = "data %#x" % at
            check(bindings.setdefault(sym, dest) == dest, "symbol %s bound to two slots" % sym)
            rel.append(dict(offset=off, type=kind, addend=addend, width=4, source=sym, target=dest))
        records.append(dict(start=start, end=end, symbol=name, offset=len(blob), length=len(body),
                            body_sha256=sha(body), target_body_sha256=sha(cap),
                            raw_equal_bytes=len(body) - len(diffs), outside_relocation_bytes=len(body) - len(mask),
                            outside_relocation_equal=len(body) - len(mask), differing_offsets=diffs,
                            calls_from=[hex(caller[0]), calls.count(start)], relocations=rel))
        blob += body
        print("%#x %s %d B: %d raw equal, %d/%d outside relocation fields equal" % (
            start, name, len(body), len(body) - len(diffs), len(body) - len(mask), len(body) - len(mask)))
    doc = dict(target_sha256=SHA, toolchain=rust, 
               windows=records)
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    for fname, content in [("bodies.bin", blob), ("records.json", text.encode())]:
        if "--write" in sys.argv:
            (HERE / fname).write_bytes(content)
        check((HERE / fname).read_bytes() == content, "stale " + fname)
    print("ok", len(records), "windows", len(blob), "bytes")


if __name__ == "__main__":
    main()
