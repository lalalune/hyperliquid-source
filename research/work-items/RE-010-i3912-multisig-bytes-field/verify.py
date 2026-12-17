#!/usr/bin/env python3
"""RE-010 #3912: compile the serde_bytes field helper of MultiSigVecData and compare it with node #115 0x3be0d40."""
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
START, END = 0x3BE0D40, 0x3BE0DBE
CALLER = 0x320065B
CALLER_FDE = (0x31FE860, 0x32010CD)
CRATE = "multisig_bytes_field::MultiSigVecData"
HELPER = "::__DeserializeWith as serde_core::de::Deserialize>::deserialize::<&mut rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>"
CALLEE = "<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<serde_bytes::bytebuf::ByteBufVisitor>"
CALLEE_FDE = (0x333C8C0, 0x333D08D)
SITES = [(17, 4)]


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
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp, CARGO_INCREMENTAL="0",
                   RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps")
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"]
        print("clean", *cmd, flush=True)
        subprocess.run(cmd, check=True, env=env, cwd=HERE)
        found = {}
        for obj in sorted(Path(tmp, "release/deps").glob("multisig_bytes_field-*.rcgu.o")):
            data = obj.read_bytes()
            if data[:4] != b"\x7fELF":
                continue
            elf = ELFFile(io.BytesIO(data))
            symtab = elf.get_section_by_name(".symtab")
            funcs = [s for s in symtab.iter_symbols()
                     if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF"]
            names = demangle([s.name for s in funcs])
            for sym, name in zip(funcs, names):
                for kind in ("visit_map", "visit_seq"):
                    if name == "<<<" + CRATE + " as serde_core::de::Deserialize>::deserialize::__Visitor as serde_core::de::Visitor>::" + kind + HELPER:
                        check(kind not in found, "duplicate " + kind)
                        found[kind] = extract(elf, funcs, sym)
        check(sorted(found) == ["visit_map", "visit_seq"], "missing helper instance")
        check(found["visit_map"] == found["visit_seq"], "the two helper instances differ")
        return found["visit_seq"]


def extract(elf, funcs, sym):
    idx, pos, size = sym["st_shndx"], sym["st_value"], sym["st_size"]
    body = elf.get_section(idx).data()[pos:pos + size]
    edges = []
    for sec in elf.iter_sections():
        if sec["sh_type"] == "SHT_RELA" and sec["sh_info"] == idx:
            table = elf.get_section(sec["sh_link"])
            for r in sec.iter_relocations():
                if pos <= r["r_offset"] < pos + size:
                    target = table.get_symbol(r["r_info_sym"])
                    name = target.name
                    if not name and target["st_info"]["type"] == "STT_SECTION":
                        owner = [f for f in funcs if f["st_shndx"] == target["st_shndx"]]
                        check(len(owner) == 1, "section symbol without one function")
                        name = owner[0].name
                    edges.append((r["r_offset"] - pos, r["r_info_type"], r["r_addend"], name))
    edges.sort()
    return body, [(o, t, a, n, d) for (o, t, a, n), d in zip(edges, demangle([e[3] for e in edges]))]


def target(data):
    elf = ELFFile(io.BytesIO(data))
    fdes = {f["start"]: f["end"] for f in eh_frame_records(data)[1]}
    check(fdes.get(START) == END, "FDE extent")
    check(fdes.get(CALLEE_FDE[0]) == CALLEE_FDE[1], "callee FDE extent")
    check(fdes.get(CALLER_FDE[0]) == CALLER_FDE[1] and CALLER_FDE[0] <= CALLER < CALLER_FDE[1], "caller FDE")

    def read(va, size):
        sec = elf.get_section_by_name(".text")
        off = va - sec["sh_addr"]
        check(0 <= off <= sec.data_size - size, "section bounds")
        return data[sec["sh_offset"] + off:sec["sh_offset"] + off + size]

    body = read(START, END - START)
    off = SITES[0][0]
    check(body[off - 1] == 0xE8, "call opcode")
    dst = START + off + 4 + struct.unpack_from("<i", body, off)[0]
    check(dst == CALLEE_FDE[0], "callee destination")
    facts = {off: "direct call to FDE %#x..%#x (%d B)" % (dst, CALLEE_FDE[1], CALLEE_FDE[1] - dst)}
    call = read(CALLER, 5)
    check(call[0] == 0xE8 and CALLER + 5 + struct.unpack_from("<i", call, 1)[0] == START, "caller")
    return body, facts


def compare(body, edges, captured):
    check(len(body) == len(captured) == END - START, "extent")
    check([(o, t, a) for o, t, a, *_ in edges] == [(o, t, -4) for o, t in SITES], "relocation layout")
    mask = set()
    for off, _, _, _, name in edges:
        check(name == CALLEE, "source callee at +%d: %s" % (off, name))
        check(body[off:off + 4] == bytes(4), "unplaced field")
        mask.update(range(off, off + 4))
    diffs = [i for i in range(len(body)) if body[i] != captured[i]]
    check(set(diffs) <= mask, "difference outside relocation fields")
    return diffs


def controls(body, edges, captured):
    flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
    other = [edges[0][:4] + ("<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<serde_core::de::ignored_any::IgnoredAny>",)]
    cases = [("opcode +0", flip(body, 0), edges, captured), ("target +40", body, edges, flip(captured, 40)),
             ("target +125", body, edges, flip(captured, 125)), ("short", body[:-1], edges, captured),
             ("placed", captured, edges, captured), ("missing relocation", body, [], captured),
             ("other callee", body, other, captured)]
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
    captured, facts = target(data)
    first = build()
    check(first == build(), "two clean builds differ")
    body, edges = first
    diffs = compare(body, edges, captured)
    controls(body, edges, captured)
    print("object", body.hex())
    print("target", captured.hex())
    record = dict(component="action-wire", target_sha256=SHA, start=START, end=END,
                  source_sha256=sha(body), target_body_sha256=sha(captured),
                  raw_equal=len(body) - len(diffs), non_relocation_equal=len(body) - 4 * len(edges),
                  differing_offsets=diffs, caller=CALLER, caller_fde=list(CALLER_FDE),
                  source_symbols=["visit_map" + HELPER, "visit_seq" + HELPER],
                  relocations=[dict(offset=o, width=4, kind=t, addend=a) for o, t, a, *_ in edges],
                  bindings=[dict(offset=e[0], source=e[4], target=facts[e[0]]) for e in edges])
    text = json.dumps(record, indent=2) + "\n"
    print(text, end="")
    for name, content in [("body.bin", body), ("records.json", text.encode())]:
        if "--write" in sys.argv:
            (HERE / name).write_bytes(content)
        check((HERE / name).read_bytes() == content, "stale " + name)
    print("%d/%d raw equal, %d/%d outside relocation fields" % (record["raw_equal"], len(body),
          record["non_relocation_equal"], record["non_relocation_equal"]))


if __name__ == "__main__":
    main()
