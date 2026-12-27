#!/usr/bin/env python3
"""RE-001 #3914: compile the risk oracle price freshness read and compare it with node #115 0x38bb170."""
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
START, END = 0x38BB170, 0x38BB325
CALLERS = [0x2BE1430, 0x2C501B0, 0x4488E43, 0x54AB860, 0x54B8210, 0x55BDB90, 0x55BE450]
SLOT = 0x64E78B0
SYMBOL = "<oracle_px::Oracle>::px"
MAX_AT = 0x4679D0
# Object field offset, ELF relocation type, addend, built symbol (None: compiler data), node #115 destination, check.
SITES = [
    (77, 2, -4, None, 0x459718, "const"),
    (87, 2, -4, None, 0x4592F8, "const"),
    (112, 9, -4, "support::duration_from_secs", 0x64E0F70, "got"),
    (205, 9, -4, "<chrono::naive::time::NaiveTime>::overflowing_add_signed", 0x64E0F78, "got"),
    (311, 9, -4, "<chrono::naive::date::NaiveDate>::add_days", 0x64E0AA0, "got"),
    (362, 2, -4, None, MAX_AT, "max"),
    (369, 2, 4, None, MAX_AT + 8, "max"),
    (376, 2, 0, None, MAX_AT + 4, "max"),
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
    idx, pos, size = sym["st_shndx"], sym["st_value"], sym["st_size"]
    body = elf.get_section(idx).data()[pos:pos + size]
    edges = []
    for sec in elf.iter_sections():
        if sec["sh_type"] == "SHT_RELA" and sec["sh_info"] == idx:
            table = elf.get_section(sec["sh_link"])
            for r in sec.iter_relocations():
                if pos <= r["r_offset"] < pos + size:
                    target = table.get_symbol(r["r_info_sym"])
                    check(target["st_info"]["type"] != "STT_SECTION", "section-relative field")
                    name = target.name
                    if name.startswith(".LCPI"):
                        sec = elf.get_section(target["st_shndx"])
                        width = sec["sh_entsize"] or 8
                        name = "const:" + sec.data()[target["st_value"]:target["st_value"] + width].hex()
                    edges.append((r["r_offset"] - pos, r["r_info_type"], r["r_addend"], name))
    edges.sort()
    names = demangle([e[3] for e in edges])
    return body, [(o, t, a, n, d) for (o, t, a, n), d in zip(edges, names)]


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp, CARGO_INCREMENTAL="0",
                   RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps")
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"]
        print("clean", *cmd, flush=True)
        subprocess.run(cmd, check=True, env=env, cwd=HERE)
        found, objects = [], {}
        for obj in sorted(Path(tmp, "release/deps").glob("oracle_px-*.rcgu.o")):
            data = obj.read_bytes()
            if data[:4] != b"\x7fELF":
                continue
            elf = ELFFile(io.BytesIO(data))
            symtab = elf.get_section_by_name(".symtab")
            for s in symtab.iter_symbols():
                if s["st_info"]["type"] == "STT_OBJECT" and s["st_shndx"] != "SHN_UNDEF":
                    sec = elf.get_section(s["st_shndx"])
                    if sec["sh_type"] != "SHT_NOBITS":
                        objects[s.name] = sec.data()[s["st_value"]:s["st_value"] + s["st_size"]]
            funcs = [s for s in symtab.iter_symbols()
                     if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF"]
            for sym, name in zip(funcs, demangle([s.name for s in funcs])):
                if name.split(".llvm.")[0] == SYMBOL:
                    found.append(extract(elf, sym))
        check(len(found) == 1, "missing or ambiguous symbol")
        body, edges = found[0]
        out = []
        for e in edges:
            data = bytes.fromhex(e[3][6:]) if e[3].startswith("const:") else objects.get(e[3], b"")
            out.append(e + (data,))
        return body, out


def target(data):
    elf = ELFFile(io.BytesIO(data))
    fdes = {f["start"]: f["end"] for f in eh_frame_records(data)[1]}
    check(fdes.get(START) == END, "FDE extent")

    def read(va, size):
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= va and va + size <= seg["p_vaddr"] + seg["p_filesz"]:
                return data[seg["p_offset"] + va - seg["p_vaddr"]:seg["p_offset"] + va - seg["p_vaddr"] + size]
        raise ValueError("unmapped %#x" % va)

    dyn = {p: (i, a) for p, i, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())}
    body = read(START, END - START)
    facts = {}
    for off, _, addend, _, dst, how in SITES:
        got = START + off + 4 + struct.unpack_from("<i", body, off)[0]
        check(got == dst, "destination at +%d" % off)
        if how == "got":
            info, value = dyn[dst]
            check(info == 8 and value in fdes, "GOT slot %#x" % dst)
            facts[off] = "GOT %#x -> RELATIVE %#x (FDE start)" % (dst, value)
        elif how == "max":
            check(dst == MAX_AT + addend + 4, "MAX field at +%d" % off)
            facts[off] = "NaiveDateTime::MAX %#x + %d" % (MAX_AT, addend + 4)
        else:
            facts[off] = "constant %#x" % dst
    check(dyn.get(SLOT) == (8, START), "GOT slot of the function")
    owners = []
    for caller in CALLERS:
        call = read(caller - 2, 6)
        check(call[:2] == b"\xff\x15" and caller + 4 + struct.unpack_from("<i", call, 2)[0] == SLOT, "caller %#x" % caller)
        owner = [(a, b) for a, b in fdes.items() if a <= caller < b]
        check(len(owner) == 1, "caller FDE")
        owners.append(owner[0])
    return body, facts, read, owners


def compare(body, edges, captured, read=None):
    check(len(body) == len(captured) == END - START, "extent")
    check([(o, t, a) for o, t, a, *_ in edges] == [(o, t, a) for o, t, a, *_ in SITES], "relocation layout")
    mask = set()
    for (off, _, _, raw, name, data), site in zip(edges, SITES):
        if site[3] is None:
            if site[5] == "const":
                check(raw.startswith("const:") and len(data) == 8, "constant at +%d" % off)
                if read is not None:
                    check(read(site[4], 8) == data, "constant bytes at +%d" % off)
            else:
                check(raw.startswith("anon.") and len(data) == 12, "MAX data at +%d" % off)
                if read is not None:
                    check(read(MAX_AT, 12) == data, "NaiveDateTime::MAX bytes")
        else:
            check(name == site[3], "source symbol at +%d: %s" % (off, name))
        check(body[off:off + 4] == bytes(4), "unplaced field")
        mask.update(range(off, off + 4))
    diffs = [i for i in range(len(body)) if body[i] != captured[i]]
    check(set(diffs) <= mask, "difference outside relocation fields")
    return diffs


def controls(body, edges, captured, read):
    flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
    swap = lambda i, e: edges[:i] + [e] + edges[i + 1:]
    cases = [("opcode +0", flip(body, 0), edges, captured), ("target +100", body, edges, flip(captured, 100)),
             ("target +436", body, edges, flip(captured, 436)), ("short", body[:-1], edges, captured),
             ("placed", captured, edges, captured), ("missing relocation", body, edges[1:], captured),
             ("other callee", body, swap(2, edges[2][:4] + ("std::time::Duration::from_secs_f64",) + edges[2][5:]), captured),
             ("slow ttl 3600 s", body, swap(1, edges[1][:5] + (struct.pack("<d", 3600.0),)), captured),
             ("other constant", body, swap(0, edges[0][:5] + (struct.pack("<d", 3600.0),)), captured),
             ("other MAX", body, swap(5, edges[5][:5] + (edges[5][5][:-1] + b"\x00",)), captured)]
    for label, b, e, c in cases:
        try:
            compare(b, e, c, read)
        except ValueError as exc:
            print("rejected", label, "-", exc)
        else:
            raise ValueError("control accepted: " + label)


EXPECTED_OFFLINE_LOG_SHA256 = 'fa5b0e6c52674eae15ff16330e083af0a7347ba27082573c3f539ac2f56d027d'

def offline_log_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_OFFLINE_LOG_SHA256 else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log', 'rb').read()):
        raise AssertionError('offline.log exact mismatch')
    check(sys.argv[1:] in ([], ["--write"]), "usage: verify.py [--write]")
    (ROOT / "work").mkdir(exist_ok=True)
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "node digest")
    rust = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    check(rust.startswith("rustc 1.95.0 "), "toolchain")
    print(HERE.name, SHA, rust, "Python", sys.version.split()[0], "pyelftools", elftools.__version__)
    captured, facts, read, owners = target(data)
    first = build()
    check(first == build(), "two clean builds differ")
    body, edges = first
    diffs = compare(body, edges, captured, read)
    controls(body, edges, captured, read)
    print("object", body.hex())
    print("target", captured.hex())
    record = dict(component="risk", target_sha256=SHA, start=START, end=END, symbol=SYMBOL,
                  source_sha256=sha(body), target_body_sha256=sha(captured),
                  raw_equal=len(body) - len(diffs), non_relocation_equal=len(body) - 4 * len(edges),
                  differing_offsets=diffs, got_slot=SLOT, callers=CALLERS, caller_fdes=[list(o) for o in owners],
                  relocations=[dict(offset=o, width=4, kind=t, addend=a) for o, t, a, *_ in edges],
                  bindings=[dict(offset=e[0], source=e[4] if s[3] else "compiler data, %d bytes" % len(e[5]),
                                 target=facts[e[0]]) for e, s in zip(edges, SITES)],
                  data_hex={str(e[0]): e[5].hex() for e, s in zip(edges, SITES) if s[3] is None})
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
