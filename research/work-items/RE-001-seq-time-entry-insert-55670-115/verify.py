#!/usr/bin/env python3
"""Packet checker for RE-001-seq-time-entry-insert-55670-115.

Checks, all against the materialized node #115 binary:
  1. binary SHA-256 matches provenance/artifacts.json
  2. MANIFEST.sha256 matches every packet file
  3. excerpts + frames.txt regenerate byte-for-byte via export_excerpts.py
  4. every excerpt line's bytes match the raw binary
     (file offset = virtual address - 0x1000 in the executable LOAD segment)
  5. every frames.txt FDE line is present in fresh readelf output
  6. census: executable-LOAD E8/E9 scan gives exactly the recorded sites
     for each routine; relocation addends are exactly the
     relocations.txt records (parsed as offset/addend pairs)
  7. records.json is semantic-only (no per-step list)
  8. model spot checks plus every test_* function in
     tests/test_seq_time_entry_insert_55670_115.py

Run from the repository root: python3 <packet>/verify.py
Prints ALL CHECKS PASSED or exits non-zero naming the failed check.
"""
import hashlib
import importlib.util
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path.cwd()
PACKET = ROOT / "research/work-items/RE-001-seq-time-entry-insert-55670-115"
BIN = ROOT / "work/hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXEC = [(0x1418300, 0x1419300, 0x4FD88A0)]
EXCERPTS = {
    "main.txt": (0x5D55670, 0x5D55816),
    "wrapper.txt": (0x5D55820, 0x5D5582F),
    "landing.txt": (0x5D55644, 0x5D55669),
}
EXPECTED_SITES = {
    0x5D55670: [(0x5D5582A, "jmp")],
    0x5D55820: [],
}
EXPECTED_RELOCS = {
    0x5D55670: [],
    0x5D55820: [],
}
EXPECTED_GLOBAL = [(0x64ED3E8, 0x5D4B100)]


def fail(msg):
    print(f"FAIL: {msg}")
    sys.exit(1)


def check_producer_paths(data, records):
    """Follow all four JNE edges and the fifth-node fallthrough."""
    steps = records["chain"]["steps"]
    if len(steps) != 5:
        fail("producer count")
    for i, branch in enumerate((0x5D556B2, 0x5D556C9, 0x5D556E0, 0x5D556F7)):
        pos = branch - 0x1000
        if data[pos:pos+2].hex() != "0f85" or data[pos+6:pos+10].hex() != "488b7620":
            fail("expected JNE followed by +0x20 link")
        dest = branch + 6 + struct.unpack_from("<i", data, pos+2)[0]
        call = dest + 10
        if (hex(dest), hex(call)) != (steps[i]["site"], steps[i]["call_site"]):
            fail("producer branch destination")
        if data[call-0x1000:call-0x1000+2].hex() != ("ffd0", "ffd1")[i % 2]:
            fail("indirect producer register")
    if (steps[4]["call_site"] != "0x5d5570e"
            or data[0x5D5470E:0x5D54714].hex() != "ff90c0000000"):
        fail("fifth producer call")
    print("producer selection: four conditional exits, one unconditional call")


def check_cleanup(data, records):
    sys.path.insert(0, str(ROOT / "tools"))
    from fde_extents import fde_extents
    from foundation_lsda_call_site import decode_lsda, parse_sections

    starts = (0x5D55670, 0x5D55644)
    frames = {f["start"]: f for f in fde_extents(data)[1] if f["start"] in starts}
    section, = (s for s in parse_sections(data) if s["name"] == ".gcc_except_table")
    results = []
    for start in starts:
        frame = frames[start]
        lsda = frame["lsda"]
        pos = lsda - section["va"]
        if not 0 <= pos < section["size"]:
            fail("LSDA outside exception table")
        offset = section["offset"] + pos
        table = decode_lsda(data, offset, 0)
        raw = table["header"]["header_bytes_hex"] + table["call_site_table_bytes_hex"]
        rows = []
        for site in table["call_sites"]:
            lo = start + site["start_offset"]
            pad = int(site["landing_pad"], 16)
            rows.append([hex(lo), hex(lo + site["byte_length"]),
                         hex(start + pad) if pad else None, site["action"]])
        results.append(dict(start=hex(start), fde=hex(frame["fde"]), lsda=hex(lsda),
                            raw=raw, ranges=rows))
    if results != records["landing_pad"]["tables"]:
        fail("sequence insert cleanup ranges")
    print("two LSDAs: only the consumer at 0x5d55766 has a landing pad")


EXPECTED_CALLERS_TSV_EXACT = ['target\tsite\tkind\tcaller_fde', '0x5d55670\t0x5d5582a\tjmp\t0x5d55820..0x5d5582f', '0x5d55820\t(none)\t-\t-']

def callers_tsv_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CALLERS_TSV_EXACT else 'callers.tsv'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if callers_tsv_exact_mismatch(open(_exact_dir / 'callers.tsv').read().splitlines()):
        raise AssertionError('callers.tsv exact mismatch')
    data = BIN.read_bytes()
    # 1. digest + provenance binding
    if hashlib.sha256(data).hexdigest() != DIGEST:
        fail("binary digest mismatch")
    prov = json.loads((ROOT / "provenance/artifacts.json").read_text())
    digests = [f["sha256"] for f in prov["files"]]
    if DIGEST not in digests:
        fail("digest not present in provenance/artifacts.json")
    # 2. manifest
    manifest = (PACKET / "MANIFEST.sha256").read_text().splitlines()
    seen = {}
    for line in manifest:
        digest, name = line.split("  ")
        seen[name] = digest
    actual = {p.name for p in PACKET.iterdir() if p.name != "MANIFEST.sha256"}
    if set(seen) != actual:
        fail(f"manifest file set mismatch: {sorted(set(seen) ^ actual)}")
    for name, digest in seen.items():
        if hashlib.sha256((PACKET / name).read_bytes()).hexdigest() != digest:
            fail(f"manifest hash mismatch for {name}")
    # 3. excerpt + frames regeneration byte-for-byte
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([sys.executable, str(PACKET / "export_excerpts.py"), tmp],
                       check=True, cwd=ROOT, capture_output=True)
        for name in list(EXCERPTS) + ["frames.txt"]:
            if (Path(tmp) / name).read_bytes() != (PACKET / name).read_bytes():
                fail(f"regenerated {name} differs from packet copy")
    # 4. every excerpt line byte-for-byte vs raw binary, including
    # objdump continuation lines
    line_re = re.compile(r"^\s*([0-9a-f]+):\t([0-9a-f ]+?)\t")
    cont_re = re.compile(r"^\s*([0-9a-f]+):\t([0-9a-f ]+?)\s*$")
    total = 0
    for name, (start, end) in EXCERPTS.items():
        prev_va = prev_len = None
        for line in (PACKET / name).read_text().splitlines():
            m = line_re.match(line)
            if m:
                va = int(m.group(1), 16)
            else:
                m = cont_re.match(line)
                if not m:
                    continue
                va = int(m.group(1), 16)
                if prev_va is None or va != prev_va + prev_len:
                    fail(f"{name}: continuation line at 0x{va:x} "
                         f"does not follow previous bytes")
            raw = bytes.fromhex(m.group(2).replace(" ", ""))
            if not (start <= va < end):
                fail(f"{name}: line address 0x{va:x} outside range")
            if data[va - 0x1000: va - 0x1000 + len(raw)] != raw:
                fail(f"{name}: bytes mismatch at 0x{va:x}")
            prev_va, prev_len = va, len(raw)
            total += 1
    print(f"excerpt lines verified byte-for-byte: {total}")
    # 5. FDE lines present in fresh readelf output
    frames = subprocess.run(["readelf", "--debug-dump=frames", str(BIN)],
                            capture_output=True, text=True, check=True).stdout
    for line in (PACKET / "frames.txt").read_text().splitlines():
        if line not in frames:
            fail(f"FDE line missing from readelf output: {line}")
    # 6. census + relocations
    for target, expected in EXPECTED_SITES.items():
        cands = []
        for off, base, size in EXEC:
            seg = data[off:off + size]
            for i in range(len(seg) - 5):
                op = seg[i]
                if op in (0xE8, 0xE9):
                    rel = struct.unpack_from("<i", seg, i + 1)[0]
                    if base + i + 5 + rel == target:
                        cands.append((base + i, op))
        confirmed = []
        for va, op in cands:
            out = subprocess.run(
                ["objdump", "-d", f"--start-address={va:#x}",
                 f"--stop-address={va + 6:#x}", str(BIN)],
                capture_output=True, text=True).stdout
            for line in out.splitlines():
                if (f"{va:x}:" in line and f"{target:x}" in line
                        and ("call" in line or "jmp" in line)):
                    confirmed.append((va, "call" if op == 0xE8 else "jmp"))
        if confirmed != expected:
            fail(f"census mismatch for {target:#x}: {confirmed} != {expected}")
        print(f"census for {target:#x}: {len(confirmed)} sites, as recorded")
    relocs = subprocess.run(["readelf", "-r", str(BIN)],
                            capture_output=True, text=True).stdout
    for target, expected in EXPECTED_RELOCS.items():
        hits = []
        for ln in relocs.splitlines():
            f = ln.split()
            if len(f) >= 4 and f[-1] == f"{target:x}":
                try:
                    hits.append((int(f[0], 16), int(f[-1], 16)))
                except ValueError:
                    pass
        if hits != expected:
            fail(f"relocation mismatch for {target:#x}: {hits}")
        print(f"relocations to {target:#x}: {len(hits)}, as recorded")
    ghits = []
    for ln in relocs.splitlines():
        f = ln.split()
        if len(f) >= 4 and f[0] == "0000064ed3e8":
            try:
                ghits.append((int(f[0], 16), int(f[-1], 16)))
            except ValueError:
                pass
    if ghits != EXPECTED_GLOBAL:
        fail(f"global relocation mismatch: {ghits}")
    print("global slot relocation at 0x64ed3e8: as recorded")
    # 7. records.json is semantic-only
    records = json.loads((PACKET / "records.json").read_text())
    blob = json.dumps(records)
    for banned in ("mnemonic", "instruction"):
        if banned in blob:
            fail(f"records.json mentions {banned}; semantic records only")
    check_producer_paths(data, records)
    check_cleanup(data, records)
    # 8. model spot checks + full test module
    spec = importlib.util.spec_from_file_location(
        "seq_time_entry_insert_55670_115",
        ROOT / "tools/seq_time_entry_insert_55670_115.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    n3 = mod.Node(0x444)
    n2 = mod.Node(0x333, n3)
    n1 = mod.Node(0x222, n2)
    head = mod.Node(0x111, n1)
    holder = mod.Holder(head, 0x5D48710, 77)
    events = []
    result = mod.insert(holder, lambda n: ("tok", 7), lambda h: 9,
                        lambda t, r, ln: 0, events)
    assert result == 0
    assert events[-1][0] == "log" and events[-1][4] == 77
    assert events[-1][5] == 7
    spec2 = importlib.util.spec_from_file_location(
        "test_seq_time_entry_insert_55670_115",
        ROOT / "tests/test_seq_time_entry_insert_55670_115.py")
    tmod = importlib.util.module_from_spec(spec2)
    spec2.loader.exec_module(tmod)
    names = [n for n in dir(tmod) if n.startswith("test_")]
    for name in names:
        getattr(tmod, name)()
    print(f"model tests pass: {len(names)}")
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
