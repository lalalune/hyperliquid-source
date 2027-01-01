#!/usr/bin/env python3
"""RE-002: rebuild the FixedBytes<256> MessagePack visit_seq of node 115 (0x3d44200) and compare it with node 115."""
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

CRATE = HERE / "harness"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SEQ = "&mut rmp_serde::decode::SeqAccess<rmp_serde::decode::ReadRefReader<[u8]>, rmp_serde::config::DefaultConfig>"
def visitor(n):
    return ("<<alt_fixedbytes_seq::AlloyFixedBytes<_> as serde_core::de::Deserialize>::deserialize::FixedVisitor<%d>"
            " as serde_core::de::Visitor>::visit_seq::<%s>" % (n, SEQ))


FUNCS = [
    dict(key="alt_fixedbytes256_rmp_visit_seq", n=256, symbol=visitor(256), start=0x3D44200, end=0x3D44582,
         caller=0x319C00B, caller_fde=(0x319BE40, 0x319C66A), len_error=0x3D470D0, bound="4981fc00010000"),
    dict(key="alt_fixedbytes20_rmp_visit_seq", n=20, symbol=visitor(20), start=0x3D45D80, end=0x3D46096,
         caller=0x316A646, caller_fde=(0x316A490, 0x316AC97), len_error=0x3D46D90, bound="4983fc14"),
]
F = FUNCS[0]
BIND = dict([
    ("core::ptr::drop_in_place::<std::io::error::Error>", ("call", 0x3D57FC0)),
    ("rmp_serde::decode::any_num::<rmp_serde::decode::ReadRefReader<[u8]>, <u8 as serde_core::de::Deserialize>::deserialize::PrimitiveVisitor>", ("got", 0x14BAE70)),
    ("_rjem_sdallocx", ("got", 0x635DE30)),
    ("memcpy", ("gotsym", "memcpy")),
])


def binding(f, name):
    """How a source symbol of function f must resolve in node 115."""
    if name == f["symbol"] + "::{closure#0}":
        return ("call", f["len_error"])
    check(name in BIND, "unbound source symbol " + name)
    return BIND[name]


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def demangle(names):
    out = subprocess.run(["c++filt", "-i"], input="\n".join(names), capture_output=True, text=True, check=True)
    return [re.sub(r"\[[0-9a-f]+\]", "", n).split(".llvm.")[0] for n in out.stdout.split("\n")[:len(names)]]


def section_relocs(elf, idx):
    """(offset, type, addend, symbol) for every relocation applied to section idx."""
    out = []
    for sec in elf.iter_sections():
        if sec["sh_type"] == "SHT_RELA" and sec["sh_info"] == idx:
            table = elf.get_section(sec["sh_link"])
            for r in sec.iter_relocations():
                out.append((r["r_offset"], r["r_info_type"], r["r_addend"], table.get_symbol(r["r_info_sym"])))
    return sorted(out, key=lambda x: x[0])


def extract(elf, sym):
    """Body bytes and (offset, type, addend, source name, data) for each relocation of the function."""
    idx, pos, size = sym["st_shndx"], sym["st_value"], sym["st_size"]
    body = elf.get_section(idx).data()[pos:pos + size]
    raw = []
    for off, typ, add, t in section_relocs(elf, idx):
        if not pos <= off < pos + size:
            continue
        name, data = t.name, b""
        if t["st_info"]["type"] == "STT_SECTION":
            held = elf.get_section(t["st_shndx"])
            if held.name.startswith(".text."):
                raw.append((off - pos, typ, add, held.name[len(".text."):].replace("unlikely.", "", 1), b""))
                continue
            blob = held.data()
            inner = [(o, ty, a, (s.name if s["st_info"]["type"] != "STT_SECTION" else elf.get_section(s["st_shndx"]).name))
                     for o, ty, a, s in section_relocs(elf, t["st_shndx"])]
            name = "data:" + held.name
            data = (blob, inner, held.name)
        raw.append((off - pos, typ, add, name, data))
    names = demangle([e[3] for e in raw])
    return body, [(o, t, a, x if x.startswith("data:") else n, d) for (o, t, a, x, d), n in zip(raw, names)], sym["st_value"], idx


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp, CARGO_INCREMENTAL="0",
                   RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps")
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"]
        print("clean", *cmd, flush=True)
        subprocess.run(cmd, check=True, env=env, cwd=CRATE, stderr=subprocess.DEVNULL)
        found, defs = dict(), dict()
        for obj in sorted(Path(tmp, "release/deps").glob("alt_fixedbytes_seq-*.rcgu.o")):
            data = obj.read_bytes()
            if data[:4] != b"\x7fELF":
                continue
            elf = ELFFile(io.BytesIO(data))
            funcs = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                     if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF"]
            for d in elf.get_section_by_name(".symtab").iter_symbols():
                if d.name.startswith("anon.") and d["st_info"]["type"] == "STT_OBJECT" and d["st_shndx"] != "SHN_UNDEF":
                    held = elf.get_section(d["st_shndx"])
                    blob = held.data()[d["st_value"]:d["st_value"] + d["st_size"]]
                    inner = []
                    for o, ty, a, t in section_relocs(elf, d["st_shndx"]):
                        if d["st_value"] <= o < d["st_value"] + d["st_size"]:
                            if not isinstance(t["st_shndx"], int):
                                inner.append((o - d["st_value"], ty, ("undefined:" + t.name).encode()))
                                continue
                            text = elf.get_section(t["st_shndx"]).data()
                            base = (t["st_value"] if t["st_info"]["type"] != "STT_SECTION" else 0) + a
                            inner.append((o - d["st_value"], ty, text[base:base + 64]))
                    defs[d.name.split(".llvm.")[0]] = (blob, inner)
            for s, name in zip(funcs, demangle([s.name for s in funcs])):
                for f in FUNCS:
                    if name == f["symbol"]:
                        body, edges, _, _ = extract(elf, s)
                        found.setdefault(f["key"], []).append((body, [e[:4] for e in edges], dict((e[0], e[4]) for e in edges if e[4])))
        out = dict()
        for f in FUNCS:
            got = found.get(f["key"], [])
            check(len(got) == 1, "function objects of %s: %d" % (f["key"], len(got)))
            for off, typ, add, name in got[0][1]:
                if name.startswith("anon."):
                    check(name in defs, "undefined data " + name)
                    got[0][2][off] = defs[name]
            if os.environ.get("DUMP"):
                for e in got[0][1]:
                    print("edge", f["key"], e)
            out[f["key"]] = got[0]
        return out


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

    def read(self, va, size):
        for seg in self.elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= va and va + size <= seg["p_vaddr"] + seg["p_filesz"]:
                off = seg["p_offset"] + va - seg["p_vaddr"]
                return self.data[off:off + size]
        raise ValueError("unmapped %x" % va)

    def function(self, f):
        check(self.fdes.get(f["start"]) == f["end"], "FDE extent")
        body = self.read(f["start"], f["end"] - f["start"])
        call = self.read(f["caller"], 5)
        check(call[0] == 0xE8 and f["caller"] + 5 + struct.unpack_from("<i", call, 1)[0] == f["start"], "direct caller")
        check(self.fdes.get(f["caller_fde"][0]) == f["caller_fde"][1], "caller FDE")
        check(f["caller_fde"][0] <= f["caller"] < f["caller_fde"][1], "caller inside its FDE")
        return body

    def fact(self, f, body, edge, data):
        off, kind, addend, name = edge
        dst = f["start"] + off + 4 + struct.unpack_from("<i", body, off)[0]
        check(addend == -4, "addend at +%d" % off)
        if name.startswith("data:"):
            blob, inner, _ = data
            check(kind == 2 and len(blob) % 4 == 0 and len(inner) == len(blob) // 4, "jump table at +%d" % off)
            got = [struct.unpack_from("<i", self.read(dst, len(blob)), 4 * i)[0] for i in range(len(inner))]
            want = []
            for i, (o, ty, a, _s) in enumerate(inner):
                check(o == 4 * i and ty == 2, "jump table entry %d" % i)
                want.append(a - 4 * i)
            have = [dst + g - f["start"] for g in got]
            check(have == want, "jump table targets %s != %s" % (have, want))
            return "jump table %x: %d entries to function offsets %s" % (dst, len(want), want)
        if name.startswith("anon."):
            blob, inner = data
            check(kind == 2, "data reference kind at +%d" % off)
            live = self.read(dst, len(blob))
            check(len(inner) == 1 and inner[0][0] == 0 and inner[0][1] == 1, "descriptor relocation")
            typ, add, _ = self.dyn.get(dst, (0, 0, ""))
            check(typ == 8, "descriptor pointer is RELATIVE")
            n = struct.unpack_from("<Q", blob, 8)[0]
            check(live[8:] == blob[8:] and live[:8] == blob[:8] == bytes(8), "descriptor bytes")
            check(self.read(add, n) == inner[0][2][:n], "descriptor string")
            return "data %x: %s (len %d, rest %s)" % (dst, inner[0][2][:n].decode(), n, blob[8:].hex())
        how, want = binding(f, name)
        if how == "call":
            check(kind == 4 and dst == want and dst in self.fdes, "call at +%d" % off)
            return "direct call to FDE %x..%x" % (dst, self.fdes[dst])
        check(kind == 9 and dst in self.dyn, "GOT relocation at +%d" % off)
        typ, add, sym = self.dyn[dst]
        if how == "gotsym":
            check(typ == 6 and sym == want, "GOT slot %x symbol" % dst)
            return "GOT %x -> GLOB_DAT %s" % (dst, want)
        check(typ == 8 and add == want and want in self.fdes, "GOT slot %x" % dst)
        return "GOT %x -> RELATIVE %x (FDE start)" % (dst, want)


def compare(f, body, edges, data, captured, target):
    check(len(body) == len(captured) == f["end"] - f["start"], "extent")
    mask, facts = set(), {}
    for edge in edges:
        off = edge[0]
        check(body[off:off + 4] == bytes(4), "unplaced field at +%d" % off)
        facts[off] = target.fact(f, captured, edge, data.get(off))
        mask.update(range(off, off + 4))
    diffs = [i for i in range(len(body)) if body[i] != captured[i]]
    rest = sorted(set(diffs) - mask)
    check(rest == [], "difference outside relocation fields: %s" % [hex(i) for i in rest])
    return diffs, facts


def controls(f, body, edges, data, captured, target):
    flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
    masked = {e[0] + k for e in edges for k in range(4)}
    last = max(i for i in range(len(body)) if i not in masked)
    call = next(i for i, e in enumerate(edges) if e[3] == "core::ptr::drop_in_place::<std::io::error::Error>")
    got = next(i for i, e in enumerate(edges) if e[1] == 9)
    jt = next(e[0] for e in edges if e[3].startswith("data:"))
    an = next(e[0] for e in edges if e[3].startswith("anon."))
    blob, inner, nm = data[jt]
    bad_jt = dict(data)
    bad_jt[jt] = (blob, inner[:1] + [(4, 2, inner[1][2] + 1, "")] + inner[2:], nm)
    ablob, ainner = data[an]
    bad_an = dict(data)
    bad_an[an] = (ablob[:8] + bytes([ablob[8] ^ 1]) + ablob[9:], ainner)
    bound = bytes.fromhex(f["bound"])
    check(captured.count(bound) == 1, "one N-element loop bound in the target")
    wider = bound[:3] + bytes([bound[3] + 1]) + bound[4:]
    cases = [("opcode +0", flip(body, 0), edges, data, captured),
             ("target +100", body, edges, data, flip(captured, 100)),
             ("target end", body, edges, data, flip(captured, last)),
             ("short", body[:-1], edges, data, captured),
             ("missing relocation", body, edges[1:], data, captured),
             ("other callee", body, edges[:call] + [edges[call][:3] + ("_rjem_sdallocx",)] + edges[call + 1:], data, captured),
             ("other GOT symbol", body, edges[:got] + [edges[got][:3] + ("other_symbol",)] + edges[got + 1:], data, captured),
             ("jump table entry", body, edges, bad_jt, captured),
             ("descriptor length", body, edges, bad_an, captured),
             ("N+1 loop bound", body, edges, data, captured.replace(bound, wider))]
    for label, b, e, d, c in cases:
        try:
            compare(f, b, e, d, c, target)
        except ValueError as exc:
            print("rejected", f["key"], label, "-", exc)
        else:
            raise ValueError("control accepted: %s %s" % (f["key"], label))


def dump_ref(off, ref):
    """JSON form of the object data behind a data relocation (jump table or error descriptor)."""
    if len(ref) == 3:
        return dict(offset=off, kind="jump-table", bytes=ref[0].hex(), entries=[list(e[:3]) for e in ref[1]])
    return dict(offset=off, kind="descriptor", bytes=ref[0].hex(), entries=[[o, t, d.hex()] for o, t, d in ref[1]])


def load_refs(record):
    """Inverse of dump_ref, used by the no-build test."""
    out = {}
    for r in record["data_refs"]:
        if r["kind"] == "jump-table":
            out[r["offset"]] = (bytes.fromhex(r["bytes"]), [tuple(e) + ("",) for e in r["entries"]], "")
        else:
            out[r["offset"]] = (bytes.fromhex(r["bytes"]), [(o, t, bytes.fromhex(d)) for o, t, d in r["entries"]])
    return out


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
    second = build()
    check(all(first[k][0] == second[k][0] and first[k][1] == second[k][1] for k in first), "two clean builds differ")
    records, bodies, lines = [], b"", []
    for f in FUNCS:
        body, edges, refs = first[f["key"]]
        captured = target.function(f)
        diffs, facts = compare(f, body, edges, refs, captured, target)
        controls(f, body, edges, refs, captured, target)
        print(f["key"], "object", body.hex())
        print(f["key"], "target", captured.hex())
        n = len(body)
        relocs = [dict(offset=o, width=4, kind=t, addend=a, start=f["start"], end=f["end"],
                       source_offset=len(bodies), source_body_sha256=sha(body)) for o, t, a, _ in edges]
        records.append(dict(key=f["key"], component="foundation", dependency="vendored-crates", start=f["start"],
                            end=f["end"], symbol=f["symbol"], source_offset=len(bodies), source_sha256=sha(body),
                            target_body_sha256=sha(captured), raw_equal=n - len(diffs),
                            non_relocation_equal=n - 4 * len(edges), differing_offsets=diffs, caller=f["caller"],
                            caller_fde=list(f["caller_fde"]), relocations=relocs,
                            bindings=[dict(offset=e[0], source=e[3], target=facts[e[0]]) for e in edges],
                            data_refs=[dump_ref(o, refs[o]) for o in sorted(refs)]))
        bodies += body
        lines.append("%s: %d/%d raw equal; %d/%d outside %d relocation fields" % (
            f["key"], n - len(diffs), n, n - 4 * len(edges), n - 4 * len(edges), len(edges)))
    text = json.dumps(dict(target_sha256=SHA, functions=records), indent=2, sort_keys=True) + "\n"
    print(text, end="")
    for name, content in [("bodies.bin", bodies), ("records.json", text.encode())]:
        if "--write" in sys.argv:
            (HERE / name).write_bytes(content)
        check((HERE / name).read_bytes() == content, "stale " + name)
    for line in lines:
        print(line)


if __name__ == "__main__":
    main()
