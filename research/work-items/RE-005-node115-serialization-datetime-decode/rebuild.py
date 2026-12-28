#!/usr/bin/env python3
"""RE-005: node #115 0x4ece880 (579 B), <chrono::DateTime<Utc> as bincode_fork::Decode>::decode, relocation-qualified rebuild.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  rebuild.py --check      compare the committed body with the target FDE and re-resolve every relocation field
  rebuild.py --rebuild    recompile and require outputs identical to bodies.bin and records.json
  rebuild.py --write      --rebuild, then write bodies.bin and records.json
  rebuild.py --negative   source controls that must not match

The build is cargo +1.95.0 --release --offline on harness/ plus the repository copy of chrono 0.4.38
(src/node115-base/vendor/chrono-0.4.38, copied into the temporary workspace; num-traits 0.2.19 from the
cargo cache): opt-level 3, lto thin, overflow-checks, codegen-units 16, tikv-jemallocator 0.6.0,
RUSTFLAGS=-Csave-temps -Csymbol-mangling-version=v0. No -Z or comparison flags.
Each relocation field is read back from the node: direct calls must land on the registered callees and
GOT slots must be RELATIVE to the expected functions. The format template must equal the compiled
template byte for byte. The captured binary is parsed, never executed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET = "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CHRONO = "src/node115-base/vendor/chrono-0.4.38"
VA = 0x4ECE880
SYM_A = "8datetime8DateTime"
SYM_B = "6Decode6decode"
EXPECT = dict([
    ("varint_decode_i64", 0x5659E00),
    ("mNtB6_6Decode6decode", 0x5821150),
    ("from_num_days_from_ce_opt", 0x1628F50),
    ("impxNtB9_7Display3fmt", 0x1689590),
    ("impmNtB9_7Display3fmt", 0x1688A20),
    ("anon.", 0x448063),
    ("format_inner", 0x141E3A0),
])

FINAL = """        match chrono::DateTime::from_timestamp(secs, nsecs) {
            Some(t) => Ok(t),
            None => Err(DecodeError::OtherString(format!("invalid time secs={secs} nsecs={nsecs}"))),
        }"""
OK_OR_ELSE = """        chrono::DateTime::from_timestamp(secs, nsecs)
            .ok_or_else(|| DecodeError::OtherString(format!("invalid time secs={secs} nsecs={nsecs}")))"""
TUPLE = "        let (secs, nsecs) = <(i64, u32)>::decode(decoder)?;"
SEPARATE = "        let secs = i64::decode(decoder)?;\n        let nsecs = u32::decode(decoder)?;"
VARINT_CALLER = "    std::hint::black_box(bincode_fork::varint_decode_i64::<SliceReader<"
NEGATIVES = [
    ("ok_or_else instead of match", (FINAL, OK_OR_ELSE), None),
    ("separate i64 and u32 decodes instead of the (i64, u32) tuple", (TUPLE, SEPARATE), None),
    ("varint_decode_i64 stand-in with one caller (endian argument folded)", None, (VARINT_CALLER, None)),
]


def check(ok, msg):
    if not ok:
        raise SystemExit("FAIL: " + msg)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def obj_functions(data):
    shoff = struct.unpack_from("<Q", data, 40)[0]
    count = struct.unpack_from("<H", data, 60)[0]
    sh = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + 64 * i) for i in range(count)]
    symtab = next(s for s in sh if s[1] == 2)
    strs = sh[symtab[6]][4]
    cstr = lambda pos: data[pos:data.index(b"\0", pos)].decode()
    syms = []
    for pos in range(symtab[4], symtab[4] + symtab[5], 24):
        name, info, _, shndx, value, size = struct.unpack_from("<IBBHQQ", data, pos)
        syms.append((cstr(strs + name), info & 15, shndx, value, size))
    rel = {}
    for s in sh:
        if s[1] == 4:
            rows = []
            for pos in range(s[4], s[4] + s[5], 24):
                off, info, add = struct.unpack_from("<QQq", data, pos)
                rows.append(dict(offset=off, width=4, kind=info & 0xffffffff, addend=add, symbol=syms[info >> 32][0]))
            rel[s[7]] = rows
    for name, typ, idx, value, size in syms:
        if typ == 2 and idx and value == 0 and size == sh[idx][5]:
            yield name, data[sh[idx][4]:sh[idx][4] + size], rel.get(idx, [])


def dyn_relocs(d, wanted):
    """Return {slot: (type, symbol name or '', addend)} for .rela.dyn rows at the wanted addresses."""
    secs = {s['name']: s for s in sections(d)}
    sym, strs, rela = secs['.dynsym'], secs['.dynstr'], secs['.rela.dyn']
    out = {}
    for pos in range(rela['offset'], rela['offset'] + rela['size'], 24):
        off, info, add = struct.unpack_from('<QQq', d, pos)
        if off in wanted:
            name = ''
            if info >> 32:
                n = struct.unpack_from('<I', d, sym['offset'] + 24 * (info >> 32))[0]
                s0 = strs['offset'] + n
                name = d[s0:d.index(b'\0', s0)].decode()
            out[off] = (info & 0xffffffff, name, add)
    return out


def at(d, va, n):
    s = next(s for s in sections(d) if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
    o = s['offset'] + va - s['address']
    return d[o:o + n]



def obj_symbol_bytes(data, wanted):
    shoff = struct.unpack_from("<Q", data, 40)[0]
    count = struct.unpack_from("<H", data, 60)[0]
    sh = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + 64 * i) for i in range(count)]
    symtab = next(s for s in sh if s[1] == 2)
    strs = sh[symtab[6]][4]
    for pos in range(symtab[4], symtab[4] + symtab[5], 24):
        name, info, _, shndx, value, size = struct.unpack_from("<IBBHQQ", data, pos)
        n = data[strs + name:data.index(b"\0", strs + name)].decode()
        if n == wanted and shndx and size:
            return data[sh[shndx][4] + value:sh[shndx][4] + value + size]
    raise SystemExit("FAIL: symbol " + wanted)


def build(lib_replace=None, main_replace=None):
    with tempfile.TemporaryDirectory(prefix="hl-datetime-decode-") as t:
        tmp = Path(t)
        shutil.copytree(HERE / "harness", tmp / "ws")
        shutil.copytree(ROOT / CHRONO, tmp / "ws/chrono")
        for rel_path, rep in (("bincode_fork/src/lib.rs", lib_replace), ("app/src/main.rs", main_replace)):
            if rep:
                p = tmp / "ws" / rel_path
                src = p.read_text(encoding="utf-8")
                check(src.count(rep[0]) == 1, "anchor in " + rel_path)
                if rep[1] is None:
                    src = "".join(line for line in src.splitlines(True) if rep[0] not in line)
                else:
                    src = src.replace(rep[0], rep[1])
                p.write_text(src, encoding="utf-8")
        env = dict(os.environ, RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0",
                   CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--target-dir", str(tmp / "t")],
                       cwd=tmp / "ws", env=env, check=True, capture_output=True)
        hits = []
        for o in sorted((tmp / "t/release/deps").glob("app-*.o")):
            data = o.read_bytes()
            for name, body, rel in obj_functions(data):
                if SYM_A in name and SYM_B in name:
                    anon = [r["symbol"] for r in rel if r["symbol"].startswith("anon.")]
                    hits.append((name, body, rel, dict((a, obj_symbol_bytes(data, a)) for a in anon)))
        check(len(hits) == 1, "%d DateTime decode instances" % len(hits))
        return hits[0]


def load_target():
    data = (ROOT / TARGET).read_bytes()
    check(sha(data) == SHA256, "target SHA-256")
    _, rows, _ = fde_extents(data)
    end = next(r["end"] for r in rows if r["start"] == VA)
    return data, at(data, VA, end - VA)


def resolve(data, tgt, rel, anon_bytes):
    """Read each relocation field back from #115 and require the expected destination."""
    slots = dyn_relocs(data, set(VA + r["offset"] + 4 + struct.unpack_from("<i", tgt, r["offset"])[0] for r in rel))
    out = []
    for r in rel:
        field = VA + r["offset"] + 4 + struct.unpack_from("<i", tgt, r["offset"])[0]
        key = next(k for k in EXPECT if k in r["symbol"])
        want = EXPECT[key]
        row = dict(r, target_field_destination=hex(field))
        if r["kind"] in (9, 41, 42):
            typ, name, add = slots[field]
            check(typ == 8 and not name, "GOT slot %s is not RELATIVE" % hex(field))
            row["got_slot_relative_to"] = hex(add)
            dest = add
        else:
            dest = field
        check(dest == want, "%s resolves to %s, expected %s" % (key, hex(dest), hex(want)))
        if key == "anon.":
            body = anon_bytes[r["symbol"]]
            check(at(data, dest, len(body)) == body, "format template bytes differ")
            row["template_bytes_equal"] = len(body)
        row["expected"] = key
        out.append(row)
    return out


def report(name, body, rel, anon, data, tgt):
    c = compare(body, tgt, rel)
    check(c["relocation_qualified"], "non-relocation differences " + str(c["non_relocation_difference_offsets"]))
    fields = resolve(data, tgt, rel, anon)
    return dict(target=dict(path=TARGET, sha256=SHA256), rustc="1.95.0 (59807616e 2026-04-14)",
                records=[dict(start=VA, end=VA + len(tgt), target_body_sha256=sha(tgt), body_sha256=sha(body),
                              source_body_sha256=sha(body), source_offset=0, source_length=len(body),
                              compiled_symbol=name, relocations=fields,
                              anon_data=dict((k, v.hex()) for k, v in anon.items()),
                              bytes=c["bytes"], raw_equal_bytes=c["raw_equal_bytes"],
                              relocation_bytes=c["relocation_bytes"],
                              equal_non_relocation_bytes=c["equal_non_relocation_bytes"],
                              non_relocation_bytes=c["non_relocation_bytes"])])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    for f in ("--check", "--rebuild", "--write", "--negative"):
        g.add_argument(f, action="store_true")
    a = ap.parse_args()
    data, tgt = load_target()
    rp, bp = HERE / "records.json", HERE / "bodies.bin"
    if a.negative:
        for label, lib_rep, main_rep in NEGATIVES:
            name, body, rel, anon = build(lib_rep, main_rep)
            c = compare(body, tgt, rel) if len(body) == len(tgt) else None
            diffs = c["non_relocation_difference_offsets"] if c else None
            shown = diffs if diffs is None or len(diffs) <= 10 else diffs[:10] + ["... %d total" % len(diffs)]
            print("NEGATIVE %s: %d B (target %d B), non-relocation difference offsets: %s" % (label, len(body), len(tgt), shown))
            check(c is None or not c["relocation_qualified"], label + " control unexpectedly matches")
        return
    if a.check:
        rec = json.loads(rp.read_text(encoding="utf-8"))["records"][0]
        body = bp.read_bytes()
        check(sha(body) == rec["body_sha256"], "bodies.bin digest")
        rel = [dict((k, r[k]) for k in ("offset", "width", "kind", "addend", "symbol")) for r in rec["relocations"]]
        anon = dict((k, bytes.fromhex(v)) for k, v in rec["anon_data"].items())
        rep = report(rec["compiled_symbol"], body, rel, anon, data, tgt)
        check(rep["records"][0] == rec, "records.json")
    else:
        name, body, rel, anon = build()
        rep = report(name, body, rel, anon, data, tgt)
        if a.write:
            rp.write_text(json.dumps(rep, indent=1) + "\n", encoding="utf-8")
            bp.write_bytes(body)
            print("WROTE records.json bodies.bin")
        else:
            check(json.loads(rp.read_text(encoding="utf-8")) == rep and bp.read_bytes() == body, "rebuild differs from committed outputs")
    r = rep["records"][0]
    for f in r["relocations"]:
        extra = (" via GOT slot RELATIVE " + f["got_slot_relative_to"]) if "got_slot_relative_to" in f else ""
        tb = (", template bytes equal: %d" % f["template_bytes_equal"]) if "template_bytes_equal" in f else ""
        print("  reloc +%d kind %d %s -> field %s%s%s" % (f["offset"], f["kind"], f["expected"], f["target_field_destination"], extra, tb))
    print("%s OK: %s..%s %d B, %d raw-equal, %d/%d non-relocation bytes equal, %d relocations (%d B)"
          % ("CHECK" if a.check else "REBUILD", hex(VA), hex(r["end"]), r["bytes"], r["raw_equal_bytes"],
             r["equal_non_relocation_bytes"], r["non_relocation_bytes"], len(r["relocations"]), r["relocation_bytes"]))


if __name__ == "__main__":
    main()
