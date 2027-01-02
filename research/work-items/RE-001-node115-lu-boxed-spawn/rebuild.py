#!/usr/bin/env python3
"""Rebuild the lu.rs:215:36 boxed-spawn probe and compare five #115 instances.

Static only: the captured node is parsed, never executed; the probe binary is
built for its post-ThinLTO object and is never executed either.
usage: rebuild.py WORKDIR [--write]
"""
import hashlib, json, shutil, struct, subprocess, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# FDE start, FDE length, allocation size (the only per-instance immediate).
INSTANCES = [(0x15d6230, 224, 0xa0), (0x2a90f00, 224, 0xb0), (0x2a911a0, 224, 0x280),
             (0x2a90fe0, 224, 0x9a0), (0x2a910c0, 224, 0x1ad0)]
KINDS = (2, 4, 9, 41, 42)
FIELDS = ("bytes", "raw_equal_bytes", "relocation_bytes", "non_relocation_bytes",
          "equal_non_relocation_bytes", "raw_equal", "relocation_qualified",
          "non_relocation_difference_offsets")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def target_body(start, size):
    data = TARGET.read_bytes()
    if not (sha(data) == TARGET_SHA256):
        raise AssertionError()
    t = ELFFile(open(TARGET, "rb")).get_section_by_name(".text")
    off = start - t["sh_addr"] + t["sh_offset"]
    return data[off:off + size]


def build(work):
    work = Path(work)
    if not (not work.exists() and str(work).startswith("work/")):
        raise AssertionError()
    shutil.copytree(HERE / "probe", work)
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--locked", "-q", "--", "-C", "save-temps"],
                   cwd=work, check=True)
    return sorted((work / "target/release/deps").glob("lubin-*.lubin.*-cgu.*.rcgu.o"))


def symbol_name(e, sym):
    if sym["st_info"]["type"] == "STT_SECTION":
        return e.get_section(sym["st_shndx"]).name
    return sym.name


def instances(obj):
    e = ELFFile(open(obj, "rb"))
    symtab = e.get_section_by_name(".symtab")
    out = []
    for s in symtab.iter_symbols():
        if s["st_info"]["type"] != "STT_FUNC" or "5lubin5spawn17h" not in s.name:
            continue
        sec = e.get_section(s["st_shndx"])
        code = sec.data()[s["st_value"]:s["st_value"] + s["st_size"]]
        rows = []
        for r in e.get_section_by_name(".rela" + sec.name).iter_relocations():
            o = r["r_offset"] - s["st_value"]
            if 0 <= o < s["st_size"]:
                kind = r.entry.r_info_type
                if not (kind in KINDS):
                    raise AssertionError(kind)
                rows.append(dict(offset=o, width=4, kind=kind, addend=r["r_addend"],
                                 symbol=symbol_name(e, symtab.get_symbol(r["r_info_sym"]))))
        out.append((s.name, code, sorted(rows, key=lambda x: x["offset"])))
    return out


def main():
    work, write = sys.argv[1], "--write" in sys.argv
    by_alloc = dict()
    for obj in build(work):
        for name, code, rows in instances(obj):
            if not (code[0x14] == 0xbf):
                raise AssertionError(name)
            by_alloc[struct.unpack_from("<I", code, 0x15)[0]] = (name, code, rows)
    records, blob = [], b""
    for start, size, alloc in INSTANCES:
        name, code, rows = by_alloc[alloc]
        tgt = target_body(start, size)
        res = compare(code, tgt, rows)
        rec = dict(start=start, end=start + size, alloc_size=alloc, probe_symbol=name,
                   target_body_sha256=sha(tgt), source_offset=len(blob), source_length=len(code),
                   source_body_sha256=sha(code), relocations=rows)
        rec.update((k, res[k]) for k in FIELDS)
        records.append(rec)
        blob += code
        print(hex(start), hex(alloc), res["bytes"], res["equal_non_relocation_bytes"], "/",
              res["non_relocation_bytes"], "qualified" if res["relocation_qualified"] else "DIFF",
              res["non_relocation_difference_offsets"])
    tool = subprocess.run(["rustc", "+1.95.0", "-V"], capture_output=True, text=True).stdout.strip()
    doc = dict(target_sha256=TARGET_SHA256, toolchain=tool, records=records)
    if write:
        (HERE / "bodies.bin").write_bytes(blob)
        (HERE / "comparison.json").write_text(json.dumps(doc, indent=1) + "\n")
    else:
        if not ((HERE / "bodies.bin").read_bytes() == blob):
            raise AssertionError()
        if not (json.loads((HERE / "comparison.json").read_text())["records"] == records):
            raise AssertionError()
        print("reproduced bodies.bin and comparison.json")


if __name__ == "__main__":
    main()
