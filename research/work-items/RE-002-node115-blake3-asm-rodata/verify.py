"""Register the .rodata of the four BLAKE3 1.7.0 x86-64 assembly units (sse2, sse41, avx2, avx512) that node #115 links.

Usage: python3 verify.py CRATE [--write]   assemble c/blake3_*_x86-64_unix.S from blake3-1.7.0.crate with GNU as, compare, check or write
       python3 verify.py                   check the committed pool.bin and records.json against #115 and the registry only

Each unit has one .rodata section without relocations (round constants, IV, rotation shuffles, counter increments). Its bytes
must occur exactly once in #115 .rodata, and every rip-relative operand of the registered blake3 windows that lands in .rodata
must fall inside one of the four placements.
"""
import argparse
import bisect
import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.with_name("RE-002-node115-small-deps-inventory")))
import inventory as inv  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "b17679a8d69b6d7fd9cd9801a536cec9fa5e5970b69f9d4747f70b39b031f5e7"
UNITS = ("sse2", "sse41", "avx2", "avx512")
SHARD = ROOT / "research/data-windows/dep-native-libraries-blake3-asm-rodata.json"
SELF = "research/data-windows/dep-native-libraries-blake3-asm-rodata.json"
NATIVE = (0x5d0ed60, 0x63efd60)
REL = lambda p: p.relative_to(ROOT).as_posix()
digest = lambda b: hashlib.sha256(b).hexdigest()


def require(c, m):
    if not c:
        raise SystemExit("FAIL: " + m)


def node():
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == TARGET, "target digest")
    from elftools.elf.elffile import ELFFile
    elf = ELFFile(io.BytesIO(raw))
    ro, tx = elf.get_section_by_name(".rodata"), elf.get_section_by_name(".text")
    return ro.data(), ro["sh_addr"], tx.data(), tx["sh_addr"]


def assemble(crate):
    from elftools.elf.elffile import ELFFile
    raw = Path(crate).read_bytes()
    require(digest(raw) == CRATE, "blake3-1.7.0.crate digest")
    out = dict()
    with tarfile.open(fileobj=io.BytesIO(raw)) as tf, tempfile.TemporaryDirectory() as tmp:
        for u in UNITS:
            src = tf.extractfile("blake3-1.7.0/c/blake3_%s_x86-64_unix.S" % u).read()
            s, o = Path(tmp) / (u + ".S"), Path(tmp) / (u + ".o")
            s.write_bytes(src)
            subprocess.run(["gcc", "-c", str(s), "-o", str(o)], check=True)
            elf = ELFFile(io.BytesIO(o.read_bytes()))
            ros = [x for x in elf.iter_sections() if x.name.startswith(".rodata")]
            require(len(ros) == 1 and elf.get_section_by_name(".rela" + ros[0].name) is None, "one .rodata without relocations in %s" % u)
            out[u] = dict(source_sha256=digest(src), align=ros[0]["sh_addralign"], data=ros[0].data())
    return out


def registered():
    out = []
    files = ["research/data-windows.json"] + sorted(REL(p) for p in (ROOT / "research/data-windows").glob("*.json"))
    for f in files:
        if f == SELF:
            continue
        for w in json.loads((ROOT / f).read_text()).get("data_windows", []):
            out.append((w["address"], w["address"] + w["size"], w["id"]))
    return sorted(out)


def blake3_targets(text, tbase, rbase, rlen):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rip = re.compile(r"\[rip ([+-]) (0x[0-9a-f]+)\]")
    out = dict()
    for w in inv.windows():
        if not NATIVE[0] <= w[0] < NATIVE[1] or inv.LABEL_CRATE.get(w[6], w[6]) != "blake3":
            continue
        for addr, size, mnem, ops in md.disasm_lite(text[w[0] - tbase:w[1] - tbase], w[0]):
            m = rip.search(ops)
            if m:
                d = int(m.group(2), 16)
                t = addr + size + (d if m.group(1) == "+" else -d)
                if rbase <= t < rbase + rlen:
                    out.setdefault(t, set()).add(w[2])
    return out


def summary(units):
    """units: name -> dict(data=bytes, align=int, source_sha256=str|None)."""
    ro, rbase, text, tbase = node()
    taken = registered()
    rows = []
    for u in UNITS:
        d = units[u]["data"]
        hits = [m.start() for m in re.finditer(re.escape(d), ro)]
        require(len(hits) == 1, "%s .rodata occurs %d times in #115" % (u, len(hits)))
        va = rbase + hits[0]
        require(va % units[u]["align"] == 0, "alignment %s" % u)
        require(not any(t[0] < va + len(d) and va < t[1] for t in taken), "registered elsewhere %s" % u)
        rows.append(dict(unit=u, va=va, size=len(d), align=units[u]["align"], sha256=digest(d), source_sha256=units[u]["source_sha256"]))
    targets = blake3_targets(text, tbase, rbase, len(ro))
    for r in rows:
        r["referenced_targets"] = sum(1 for t in targets if r["va"] <= t < r["va"] + r["size"])
    outside = sorted(hex(t) for t in targets if not any(r["va"] <= t < r["va"] + r["size"] for r in rows))
    require(not outside, "blake3 .rodata targets outside the four units: %s" % outside)
    return rows, len(targets)


def outputs(units, rows, ntargets):
    blob = bytearray()
    for r in rows:
        r["offset"] = len(blob)
        blob.extend(units[r["unit"]]["data"])
    report = dict(target_sha256=TARGET, crate_sha256=CRATE, assembler="GNU as via gcc -c (binutils 2.42 on the reviewing box)",
                  pool_bin_sha256=digest(bytes(blob)), blake3_rodata_targets=ntargets, units=rows)
    shard = []
    for r in rows:
        shard.append(dict(id="node115-blake3-asm-rodata-%x" % r["va"], target="node115", component="foundation", dependency="native-libraries",
                          label="blake3 1.7.0 blake3_%s_x86-64_unix.S .rodata (%d B, %d referenced addresses)" % (r["unit"], r["size"], r["referenced_targets"]),
                          section=".rodata", address=r["va"], size=r["size"], target_body_sha256=r["sha256"],
                          source=dict(path=REL(HERE / "pool.bin"), encoding="binary", offset=r["offset"], length=r["size"], body_sha256=r["sha256"]),
                          source_kind="GNU as assembly of blake3-1.7.0 c/blake3_%s_x86-64_unix.S: its single .rodata section (no relocations)" % r["unit"],
                          boundary_basis="Whole .rodata input section of one assembly unit; the bytes occur exactly once in #115 .rodata at a %d-aligned address; bytes compared" % r["align"],
                          evidence=REL(HERE / "records.json")))
    return {HERE / "pool.bin": bytes(blob), HERE / "records.json": (json.dumps(report, indent=1) + "\n").encode(),
            SHARD: (json.dumps(dict(schema_version=1, windows=[], data_windows=shard), indent=1) + "\n").encode()}


def offline_check():
    rep = json.loads((HERE / "records.json").read_text())
    blob = (HERE / "pool.bin").read_bytes()
    require(digest(blob) == rep["pool_bin_sha256"], "pool.bin")
    units = {r["unit"]: dict(data=blob[r["offset"]:r["offset"] + r["size"]], align=r["align"], source_sha256=r["source_sha256"]) for r in rep["units"]}
    rows, n = summary(units)
    require([(r["unit"], r["va"], r["size"], r["referenced_targets"]) for r in rows] ==
            [(r["unit"], r["va"], r["size"], r["referenced_targets"]) for r in rep["units"]] and n == rep["blake3_rodata_targets"], "records")
    return dict(windows=len(rows), bytes=len(blob), blake3_rodata_targets=n)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("crate", type=Path, nargs="?")
    p.add_argument("--write", action="store_true")
    a = p.parse_args()
    if a.crate is None:
        print("offline", offline_check())
        return
    units = assemble(a.crate)
    rows, n = summary(units)
    for path, raw in outputs(units, rows, n).items():
        if a.write:
            path.write_bytes(raw)
        else:
            require(path.read_bytes() == raw, "drift " + REL(path))
        print(digest(raw), REL(path))
    print("offline", offline_check())
    print("OK")


if __name__ == "__main__":
    main()
