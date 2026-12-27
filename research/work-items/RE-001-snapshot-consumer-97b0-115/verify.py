#!/usr/bin/env python3
"""Self-check for this work item.  Usage (from the repository root):
    python3 research/work-items/RE-001-snapshot-consumer-97b0-115/verify.py

Checks, in order (fails fast with a named check):
  1. artifact digest: work/hl-node-115.bin matches provenance/artifacts.json
  2. manifest: every packet file's SHA-256 matches MANIFEST.sha256
  3. excerpt regeneration: fresh objdump output is byte-for-byte the
     committed excerpt (the re-shipped excerpts were regenerated with the
     same command and diffed byte-for-byte against the source packets)
  4. excerpt bytes: every instruction line's bytes match the raw binary
     at the mapped file offset (program-header mapping)
  5. FDE lines: every line of frames.txt appears in a fresh readelf dump
  6. census: a fresh census run reproduces callers.tsv and relocations.txt
  7. records + model spot check: the JSON parses, derive_names.py
     reproduces its registry and pair table, and the model renders the
     spot-check map
  8. model tests: tests/test_snapshot_consumer_97b0_115.py exits 0
  9. literals and digit-pair table: the pinned .rodata literals and the
     13 digit-pair chunks assemble to the model's table
"""

import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BIN = ROOT / "work" / "hl-node-115.bin"
PACKET = HERE

sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "tools"))
import census as census_mod
import export_excerpts as export_mod
import snapshot_consumer_97b0_115 as model

FAILURES = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (" " + detail if detail else ""))
    if not ok:
        FAILURES.append(name)


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_segments(data):
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
    loads = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, _f, p_offset, p_vaddr, _p, p_filesz, _m, _a = \
            struct.unpack_from("<IIQQQQQQ", data, off)
        if p_type == 1:
            loads.append((p_offset, p_vaddr, p_filesz))
    return loads


def vaddr_to_offset(loads, vaddr, size):
    for p_offset, p_vaddr, p_filesz in loads:
        if p_vaddr <= vaddr and vaddr + size <= p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr)
    return None


INSTR_RE = re.compile(r"^\s+([0-9a-f]+):\t([0-9a-f ]+?)(?:\t|$)")


EXPECTED_CENSUS_PY_EXACT = ['#!/usr/bin/env python3', '"""Census for this work item: exhaustive direct call / tail-jump scan.', '', 'Usage (from the repository root):', '    python3 research/work-items/RE-001-snapshot-consumer-97b0-115/census.py', '', 'Method: scan every executable PT_LOAD segment byte-by-byte for E8 (call)', 'and E9 (jmp) rel32 forms, compute each candidate target, and keep only', 'the sites whose target is one of the pinned addresses.  Every kept site', 'is then confirmed by disassembling its containing FDE (from readelf) and', 'checking that an instruction really starts at the site and calls/jumps', 'to the target.  Stored qwords are 8-byte little-endian occurrences of a', 'pinned address anywhere in the file, mapped to virtual addresses through', 'the PT_LOAD headers; occurrences inside .rela.dyn are relocation addends,', 'reported separately.  RELATIVE relocations with a pinned address as the', 'addend are listed from readelf -r.', '', 'The output files callers.tsv and relocations.txt in this directory are', 'the committed census; verify.py re-runs this logic and compares.', '"""', '', 'import json', 'import re', 'import struct', 'import subprocess', 'from pathlib import Path', '', 'HERE = Path(__file__).resolve().parent', 'ROOT = HERE.parents[2]', 'BIN = ROOT / "work" / "hl-node-115.bin"', '', 'TARGETS = {', '    "consumer": 0x5EF97B0,', '    "fmt_pct": 0x5EEC680,', '    "map_find_insert": 0x5EF40A0,', '    "map_insert": 0x5EF3C80,', '    "map_insert_pos": 0x5EF3AC0,', '    "map_node_create": 0x5EF3ED0,', '    "string_compare": 0x5EEB970,', '    "string_move_assign": 0x5EEBB20,', '    "string_assign": 0x5EEBD00,', '    "walker": 0x5D4D490,', '    "global_int_map": 0x65039C8,', '    "global_int_map_base": 0x65039C0,', '}', '', 'FDE_RE = re.compile(r"pc=000000000([0-9a-f]+)\\.\\.000000000([0-9a-f]+)")', 'CALL_RE = re.compile(', '    r"^\\s+([0-9a-f]+):\\t[0-9a-f ]+\\t(call|jmp)\\s+([0-9a-f]+)", re.M)', '', '', 'def load_segments():', '    data = BIN.read_bytes()', '    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]', '    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)', '    exec_segs, loads = [], []', '    for i in range(e_phnum):', '        off = e_phoff + i * e_phentsize', '        p_type, p_flags, p_offset, p_vaddr, _p, p_filesz, _m, _a = \\', '            struct.unpack_from("<IIQQQQQQ", data, off)', '        if p_type != 1:', '            continue', '        loads.append((p_offset, p_vaddr, p_filesz))', '        if p_flags & 1:', '            exec_segs.append((p_offset, p_vaddr, p_filesz))', '    return data, exec_segs, loads', '', '', 'def file_offset_to_vaddr(loads, offset):', '    for p_offset, p_vaddr, p_filesz in loads:', '        if p_offset <= offset < p_offset + p_filesz:', '            return p_vaddr + (offset - p_offset)', '    return None', '', '', 'def fde_ranges():', '    out = subprocess.run(', '        ["readelf", "--debug-dump=frames-interp", str(BIN)],', '        check=True, capture_output=True, text=True).stdout', '    ranges = []', '    for line in out.splitlines():', '        m = FDE_RE.search(line)', '        if m:', '            ranges.append((int(m.group(1), 16), int(m.group(2), 16)))', '    return sorted(ranges)', '', '', 'def containing_fde(ranges, addr):', '    for start, stop in ranges:', '        if start <= addr < stop:', '            return (start, stop)', '    return None', '', '', 'def disassemble(start, stop):', '    out = subprocess.run(', '        ["objdump", "-d",', '         "--start-address=%#x" % start, "--stop-address=%#x" % stop,', '         str(BIN)],', '        check=True, capture_output=True, text=True).stdout', '    found = {}', '    for m in CALL_RE.finditer(out):', '        found[int(m.group(1), 16)] = (m.group(2), int(m.group(3), 16))', '    return found', '', '', 'def scan_calls(data, exec_segs, ranges):', '    """Return {target: {\'call\': [sites], \'jmp\': [sites]}} (confirmed)."""', '    result = {t: {"call": [], "jmp": []} for t in TARGETS.values()}', '    dis_cache = {}', '    for p_offset, p_vaddr, p_filesz in exec_segs:', '        seg = data[p_offset:p_offset + p_filesz]', '        for opcode, kind in ((0xE8, "call"), (0xE9, "jmp")):', '            idx = 0', '            while True:', '                j = seg.find(bytes([opcode]), idx)', '                if j < 0:', '                    break', '                idx = j + 1', '                if j + 5 > len(seg):', '                    continue', '                rel = struct.unpack_from("<i", seg, j + 1)[0]', '                site = p_vaddr + j', '                target = site + 5 + rel', '                if target not in result:', '                    continue', '                fde = containing_fde(ranges, site)', '                if fde is None:', '                    continue', '                if fde not in dis_cache:', '                    dis_cache[fde] = disassemble(*fde)', '                got = dis_cache[fde].get(site)', '                if got == (kind, target):', '                    result[target][kind].append(site)', '    for target in result:', '        result[target]["call"].sort()', '        result[target]["jmp"].sort()', '    return result', '', '', 'def scan_stored_qwords(data, loads):', '    """Return {target: [vaddr, ...]} for 8-byte LE occurrences."""', '    result = {}', '    sections = subprocess.run(', '        ["readelf", "-S", "-W", str(BIN)],', '        check=True, capture_output=True, text=True).stdout', '    rela = None', '    for line in sections.splitlines():', '        m = re.search(r"\\.rela\\.dyn\\s+RELA\\s+([0-9a-f]+)\\s+([0-9a-f]+)\\s+([0-9a-f]+)",', '                      line)', '        if m:', '            rela = (int(m.group(1), 16), int(m.group(2), 16),', '                    int(m.group(3), 16))', '    for target in TARGETS.values():', '        pat = struct.pack("<Q", target)', '        hits, idx = [], 0', '        while True:', '            j = data.find(pat, idx)', '            if j < 0:', '                break', '            idx = j + 1', '            vaddr = file_offset_to_vaddr(loads, j)', '            if vaddr is None:', '                continue', '            in_rela = bool(rela and rela[0] <= vaddr < rela[0] + rela[2])', '            hits.append((vaddr, in_rela))', '        result[target] = hits', '    return result', '', '', 'def scan_relative_relocations():', '    out = subprocess.run(["readelf", "-r", str(BIN)],', '                         check=True, capture_output=True, text=True).stdout', '    found = {t: [] for t in TARGETS.values()}', '    for line in out.splitlines():', '        m = re.match(', '            r"([0-9a-f]+)\\s+000000000008\\s+R_X86_64_RELATIVE\\s+([0-9a-f]+)",', '            line.strip())', '        if not m:', '            continue', '        offset, addend = int(m.group(1), 16), int(m.group(2), 16)', '        if addend in found:', '            found[addend].append(offset)', '    for target in found:', '        found[target].sort()', '    return found', '', '', 'def main():', '    data, exec_segs, loads = load_segments()', '    ranges = fde_ranges()', '    calls = scan_calls(data, exec_segs, ranges)', '    stored = scan_stored_qwords(data, loads)', '    rels = scan_relative_relocations()', '    tsv_lines = ["target\\tkind\\tsite"]', '    for name, target in TARGETS.items():', '        for kind in ("call", "jmp"):', '            for site in calls[target][kind]:', '                tsv_lines.append("0x%x\\t%s\\t0x%x" % (target, kind, site))', '    (HERE / "callers.tsv").write_text("\\n".join(tsv_lines) + "\\n")', '    rel_lines = []', '    for name, target in TARGETS.items():', '        rel_lines.append("0x%x relative_records:%s" % (', '            target, (" " + " ".join("0x%x" % o for o in rels[target]))', '            if rels[target] else " none"))', '        rel_lines.append("0x%x stored_qwords:%s" % (', '            target, (" " + " ".join(', '                "0x%x%s" % (v, " (in .rela.dyn, addend field)" if r else "")', '                for v, r in stored[target])) if stored[target] else " none"))', '    (HERE / "relocations.txt").write_text("\\n".join(rel_lines) + "\\n")', '    for name, target in TARGETS.items():', '        print("%s 0x%x: calls=%s jmps=%s rel=%s stored=%s" % (', '            name, target, [hex(s) for s in calls[target]["call"]],', '            [hex(s) for s in calls[target]["jmp"]],', '            [hex(o) for o in rels[target]],', '            [(hex(v), r) for v, r in stored[target]]))', '', '', 'if __name__ == "__main__":', '    main()']

def census_py_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CENSUS_PY_EXACT else 'census.py'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if census_py_exact_mismatch(open(_exact_dir / 'census.py').read().splitlines()):
        raise AssertionError('census.py exact mismatch')
    data = BIN.read_bytes()
    loads = load_segments(data)

    # 1. artifact digest
    prov = json.loads((ROOT / "provenance" / "artifacts.json").read_text())
    want = next(f["sha256"] for f in prov["files"]
                if f["path"] == "artifacts/node/115/hl-node")
    check("artifact digest", sha256_file(BIN) == want, want[:12])

    # 2. manifest
    manifest = {}
    for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        manifest[name.strip()] = digest
    bad = [n for n, d in manifest.items()
           if sha256_file(PACKET / n) != d]
    extra = sorted(p.name for p in PACKET.iterdir()
                   if p.is_file() and p.name not in manifest
                   and p.name != "MANIFEST.sha256")
    check("manifest", not bad and not extra,
          "bad=%s extra=%s" % (bad, extra))

    # 3. excerpt regeneration
    regen_bad = []
    for name, (start, stop) in export_mod.EXCERPTS.items():
        out = subprocess.run(
            ["objdump", "-d", "--start-address=%#x" % start,
             "--stop-address=%#x" % stop, "work/hl-node-115.bin"],
            cwd=str(ROOT), check=True, capture_output=True, text=True).stdout
        if (PACKET / name).read_text() != out:
            regen_bad.append(name)
    check("excerpt regeneration", not regen_bad, str(regen_bad))

    # 4. excerpt bytes vs raw binary
    n_lines = n_bad = 0
    for path in sorted(PACKET.glob("*.txt")):
        if path.name in ("frames.txt", "callers.tsv", "relocations.txt"):
            continue
        for line in path.read_text().splitlines():
            m = INSTR_RE.match(line)
            if not m:
                continue
            addr = int(m.group(1), 16)
            raw = bytes.fromhex(m.group(2).replace(" ", ""))
            n_lines += 1
            off = vaddr_to_offset(loads, addr, len(raw))
            if off is None or data[off:off + len(raw)] != raw:
                n_bad += 1
                if n_bad <= 5:
                    print("  byte mismatch %s:%#x" % (path.name, addr))
    check("excerpt bytes vs binary", n_bad == 0,
          "%d lines, %d bad" % (n_lines, n_bad))

    # 5. FDE lines
    frames_out = subprocess.run(
        ["readelf", "--debug-dump=frames-interp", str(BIN)],
        check=True, capture_output=True, text=True).stdout
    missing = [ln for ln in (PACKET / "frames.txt").read_text().splitlines()
               if ln.strip() and ln not in frames_out]
    check("FDE lines", not missing, str(missing))

    # 6. census reproduction
    cdata, exec_segs, cloads = census_mod.load_segments()
    calls = census_mod.scan_calls(cdata, exec_segs, census_mod.fde_ranges())
    stored = census_mod.scan_stored_qwords(cdata, cloads)
    rels = census_mod.scan_relative_relocations()
    tsv_lines = ["target\tkind\tsite"]
    for _name, target in census_mod.TARGETS.items():
        for kind in ("call", "jmp"):
            for site in calls[target][kind]:
                tsv_lines.append("0x%x\t%s\t0x%x" % (target, kind, site))
    rel_lines = []
    for _name, target in census_mod.TARGETS.items():
        rel_lines.append("0x%x relative_records:%s" % (
            target, (" " + " ".join("0x%x" % o for o in rels[target]))
            if rels[target] else " none"))
        rel_lines.append("0x%x stored_qwords:%s" % (
            target, (" " + " ".join(
                "0x%x%s" % (v, " (in .rela.dyn, addend field)" if r else "")
                for v, r in stored[target])) if stored[target] else " none"))
    tsv_ok = (PACKET / "callers.tsv").read_text().splitlines() == tsv_lines
    rel_ok = (PACKET / "relocations.txt").read_text().splitlines() == rel_lines
    check("census reproduction", tsv_ok and rel_ok,
          "tsv=%s rel=%s" % (tsv_ok, rel_ok))

    # 7. records + derive_names + model spot check
    records = json.loads((PACKET / "records.json").read_text())
    proc = subprocess.run(
        [sys.executable, str(HERE / "derive_names.py")],
        capture_output=True, text=True)
    derived = json.loads(proc.stdout) if proc.returncode == 0 else {}
    # records.json entries carry extra fields (literal addresses, notes);
    # compare the (key, name) pairs, which is what derive_names pins.
    reg_ok = ([(e["key"], e["name"]) for e in derived.get("registry", [])]
              == [(e["key"], e["name"])
                  for e in records["registry"]["entries"]])
    pairs_ok = ([(e["key"], e["first"], e["second"])
                 for e in derived.get("pair_table", [])]
                == [(e["key"], e["first"], e["second"])
                    for e in records["pair_table"]["entries"]])
    spot = records["model_spot_check"]
    rendered = model.build_map(spot["input"]["counters"],
                               spot["input"]["slot_now"],
                               spot["input"]["last"])
    spot_ok = rendered == spot["expected_map"]
    check("records + derive_names + spot check",
          proc.returncode == 0 and reg_ok and pairs_ok and spot_ok,
          "derive=%d reg=%s pairs=%s spot=%s"
          % (proc.returncode, reg_ok, pairs_ok, spot_ok))

    # 8. model tests
    proc = subprocess.run(
        [sys.executable, "tests/test_snapshot_consumer_97b0_115.py"],
        cwd=str(ROOT), capture_output=True, text=True)
    check("model tests", proc.returncode == 0,
          proc.stdout.strip().splitlines()[-1] if proc.stdout else proc.stderr[-200:])

    # 9. literals and digit-pair table.  The table build is parsed from
    # main.txt: each movdqa loads one chunk into an xmm register and the
    # matching movaps/movups stores it at rsp+0x70+offset, so the table
    # is assembled by store offset, not by load order.  Both builds in
    # the routine (0x5ef98a5 and the pair-path rebuild at 0x5ef9cc1) must
    # agree with the chunks/store_offsets recorded in records.json.
    def parse_table_build(start, stop):
        load_re = re.compile(r"movdqa\s+[^,]+,%(xmm\d+)\s+# ([0-9a-f]+)")
        store_re = re.compile(
            r"mov(?:aps|ups)\s+%(xmm\d+),0x([0-9a-f]+)\(%rsp\)")
        pending, pairs = {}, []
        for line in (PACKET / "main.txt").read_text().splitlines():
            m = INSTR_RE.match(line)
            if not m:
                continue
            addr = int(m.group(1), 16)
            if not (start <= addr < stop):
                continue
            lm = load_re.search(line)
            if lm:
                pending[lm.group(1)] = int(lm.group(2), 16)
            sm = store_re.search(line)
            if sm and sm.group(1) in pending:
                pairs.append((pending.pop(sm.group(1)),
                              int(sm.group(2), 16) - 0x70))
        return sorted(pairs, key=lambda p: p[1])

    def read_vaddr(addr, size):
        off = vaddr_to_offset(loads, addr, size)
        assert off is not None, hex(addr)
        return data[off:off + size]

    lit_ok = True
    for addr, want_bytes in (
            (0x432165, b"%f\x00"),
            (0x43C580, b"db.uptime\x00"),
            (0x4408A7, b"map::at\x00"),
            (0x4496CF, b"-\x00")):
        if read_vaddr(addr, len(want_bytes)) != want_bytes:
            lit_ok = False
            print("  literal mismatch at %#x" % addr)
    divisor = struct.unpack("<d", read_vaddr(0x4599A0, 8))[0]
    if divisor != 1000000.0:
        lit_ok = False
        print("  divisor at 0x4599a0 is %r" % divisor)
    table_rec = records["decimal_conversion"]["digit_pair_table"]
    want_pairs = list(zip(
        [int(c, 16) for c in table_rec["chunks"]],
        table_rec["store_offsets"]))
    build1 = parse_table_build(0x5EF98A5, 0x5EF9984)
    build2 = parse_table_build(0x5EF9CC1, 0x5EF9D98)
    pairs_ok = build1 == want_pairs and build2 == want_pairs
    buf = bytearray(200)
    for src, off in build1:
        chunk = read_vaddr(src, 16)
        buf[off:min(off + 16, 200)] = chunk[:max(0, 200 - off)]
    table_ok = bytes(buf) == model.DIGIT_TABLE
    check("literals + digit-pair table",
          lit_ok and pairs_ok and table_ok,
          "lit=%s pairs=%s table=%s" % (lit_ok, pairs_ok, table_ok))

    print("ALL CHECKS PASSED" if not FAILURES
          else "FAILURES: %s" % ", ".join(FAILURES))
    sys.exit(1 if FAILURES else 0)


if __name__ == "__main__":
    main()
