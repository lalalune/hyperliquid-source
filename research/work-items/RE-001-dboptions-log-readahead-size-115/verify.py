"""Checker for RE-001-dboptions-log-readahead-size-115.

Run from the repository root:
    python3 research/work-items/RE-001-dboptions-log-readahead-size-115/verify.py

Checks, in order:
  1. artifact digest against provenance/artifacts.json
  2. MANIFEST.sha256 entries (hash + exactly two spaces + name)
  3. excerpt regeneration against a fresh objdump run (relative binary path)
  4. fixed samples + 3 seeded random gate spots byte-for-byte against fresh
     objdump AND the raw binary (vaddr -> file offset via PT_LOAD segments)
  5. FDE ranges in frames.txt against a fresh objdump --dwarf=frames run
     (exact-match: the committed file must carry exactly one FDE header
     line per excerpt window, no missing and no extra)
  5b. records.json pinned claims against the digest, the windows, the
     expected call/displacement censuses and the model
  6. census reproduction (call counts and displacement totals)
  7. model constants (offsets, defaults, OptionTypeInfo map, embeds)
  8. relocation records in relocations.txt against a fresh readelf -r run
     (exact-match: every committed record present, one per pinned offset)
  9. data literals against the raw binary
 10. the model test suite passes
"""

import hashlib
import json
import os
import random
import re
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
BIN = "work/hl-node-115.bin"
BIN_ABS = os.path.join(ROOT, BIN)

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WINDOWS = [
    ("dboptions-ctor-60b2db0.objdump.txt", 0x60B2DB0, 0x60B3154),
    ("dboptions-copy-ctor-5d38750.objdump.txt", 0x5D38750, 0x5D38DA5),
    ("dboptions-options-ctor-60b3280.objdump.txt", 0x60B3280, 0x60B3B87),
    ("dboptions-assign-60c3480.objdump.txt", 0x60C3480, 0x60C3AF4),
    ("immutabledboptions-ctor-60a3b60.objdump.txt", 0x60A3B60, 0x60A4363),
    ("immutabledboptions-copy-5da6bc0.objdump.txt", 0x5DA6BC0, 0x5DA7600),
    ("builddboptions-60c2e20.objdump.txt", 0x60C2E20, 0x60C3477),
    ("static-init-60aa2b0.objdump.txt", 0x60AA2B0, 0x60B1D78),
    ("dboptions-configurable-ctor-60a47f0.objdump.txt", 0x60A47F0, 0x60A636B),
    ("configoptions-ctor-60bb890.objdump.txt", 0x60BB890, 0x60BB932),
    ("persist-60d4a00.objdump.txt", 0x60D4A00, 0x60D4B7E),
    ("persist-inner-60d2820.objdump.txt", 0x60D2820, 0x60D49D3),
    ("verify-options-60d13a0.objdump.txt", 0x60D13A0, 0x60D24EA),
    ("parse-60cfb60.objdump.txt", 0x60CFB60, 0x60D1354),
]

# (vaddr, instruction bytes) pinned by direct reads of the excerpts.
FIXED_SAMPLES = [
    (0x60B2FE9, bytes.fromhex("48c7832002000000000000")),  # ctor movq $0,0x220(%rbx)
    (0x60D4A6C, bytes.fromhex("488b8320020000")),  # outer Persist mov 0x220(%rbx),%rax
    (0x60A40C9, bytes.fromhex("488b8520020000")),  # immutable ctor mov 0x220(%rbp),%rax
    (0x60A40D0, bytes.fromhex("488983a0010000")),  # immutable ctor mov %rax,0x1a0(%rbx)
    (0x60C332F, bytes.fromhex("488b85a0010000")),  # BuildDBOptions mov 0x1a0(%rbp),%rax
    (0x60C3336, bytes.fromhex("48898320020000")),  # BuildDBOptions mov %rax,0x220(%rbx)
    (0x60AFA9C, bytes.fromhex("48c785f0b3ffffa0010000")),  # map movq $0x1a0 (log_readahead)
    (0x60BB8DB, bytes.fromhex("48c7473000000800")),  # ConfigOptions movq $0x80000,0x30(%rdi)
    (0x5D38B52, bytes.fromhex("488b8520020000")),  # copy ctor mov 0x220(%rbp),%rax
    (0x5D38B60, bytes.fromhex("48898320020000")),  # copy ctor mov %rax,0x220(%rbx)
    (0x60AF8C4, bytes.fromhex("48c78570b2ffff98010000")),  # map movq $0x198 (avoid)
    (0x60AF9B0, bytes.fromhex("48c78530b3ffff9a010000")),  # map movq $0x19a (write_dbid)
    (0x60AFB79, bytes.fromhex("48c785b0b4ffffb8010000")),  # map movq $0x1b8 (best_efforts)
    (0x60AFC6C, bytes.fromhex("48c78570b5ffffbc010000")),  # map movq $0x1bc (max_bgerror)
]

EXPECTED_CALLS = {
    0x60B2DB0: 11, 0x5D38750: 3, 0x60B3280: 6, 0x60C3480: 3,
    0x60A3B60: 6, 0x5DA6BC0: 4, 0x60C2E20: 12, 0x60D4A00: 1,
    0x60D2820: 1, 0x60D13A0: 1, 0x60CFB60: 1,
}

FAILS = []


def fail(msg):
    FAILS.append(msg)
    print("FAIL:", msg)


def segments(data):
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr = struct.unpack_from("<IIQQ", data, off)
        p_filesz = struct.unpack_from("<Q", data, off + 32)[0]
        if p_type == 1:
            segs.append((p_offset, p_vaddr, p_filesz))
    return segs


def v2o(segs, vaddr):
    for p_offset, p_vaddr, p_filesz in segs:
        if p_vaddr <= vaddr < p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr)
    return None


def objdump(args):
    return subprocess.run(["objdump"] + args + [BIN], cwd=ROOT,
                          capture_output=True, text=True, check=True).stdout


def parse_excerpt(path):
    """(vaddr, bytes) pairs from one objdump excerpt file.

    Long instructions wrap: the continuation line carries an address but
    no mnemonic, so its bytes are appended to the previous instruction.
    """
    out = []
    line_re = re.compile(r"^\s+([0-9a-f]+):\t((?:[0-9a-f]{2} )+)(.*)$")
    for line in open(path):
        m = line_re.match(line)
        if not m:
            continue
        b = bytes.fromhex(m.group(2).replace(" ", ""))
        if m.group(3).strip() == "":
            if out:
                prev_addr, prev_bytes = out[-1]
                out[-1] = (prev_addr, prev_bytes + b)
            continue
        out.append((int(m.group(1), 16), b))
    return out


def data_lines(path):
    """Non-comment, non-empty lines of a committed packet file."""
    lines = []
    for raw in open(path):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        lines.append(line)
    return lines


def check_frames_exact(fresh_frames):
    """Exact-match the committed frames.txt against a fresh dump.

    The old check only required each committed line to appear in the
    fresh output, so an empty or truncated frames.txt passed. The
    committed file must now carry exactly one FDE header line per
    excerpt window, and that set must equal the fresh FDE headers for
    those windows: nothing missing, nothing extra.
    """
    committed = data_lines(os.path.join(HERE, "frames.txt"))
    if not committed:
        fail("frames.txt has no FDE lines (empty or comment-only)")
        return
    if len(committed) != len(WINDOWS):
        fail("frames.txt has %d FDE lines, expected %d (one per window)"
             % (len(committed), len(WINDOWS)))
    starts = {start for _name, start, _stop in WINDOWS}
    fresh = set()
    for line in fresh_frames.splitlines():
        line = line.strip()
        if " FDE cie=" not in line:
            continue
        m = re.search(r"pc=([0-9a-f]+)\.\.([0-9a-f]+)", line)
        if m and int(m.group(1), 16) in starts:
            fresh.add(line)
    for line in committed:
        if line not in fresh:
            fail("frames.txt line missing from fresh frames: " + line[:60])
    for line in sorted(fresh - set(committed)):
        fail("fresh FDE header for a window missing from frames.txt: "
             + line[:60])


def check_records():
    """Cross-check the committed records.json against this checker.

    records.json was never read, so a packet with a wrong digest, a
    wrong answer or invented census numbers passed. The pinned claims
    below must now match the node digest, the excerpt windows, the
    expected censuses and the model this checker enforces.
    """
    try:
        rec = json.load(open(os.path.join(HERE, "records.json")))
    except (OSError, ValueError) as e:
        fail("records.json unreadable: %s" % e)
        return
    if rec.get("work_item") != "RE-001-dboptions-log-readahead-size-115":
        fail("records.json work_item wrong: %r" % rec.get("work_item"))
    if rec.get("task") != "RE-001":
        fail("records.json task wrong: %r" % rec.get("task"))
    if rec.get("artifact_sha256") != DIGEST:
        fail("records.json artifact_sha256 != node #115 digest")
    if rec.get("answer") != ("DBOptions+0x220 is rocksdb::DBOptions::"
                             "log_readahead_size (size_t, default 0)"):
        fail("records.json answer wrong: %r" % rec.get("answer"))
    cat = rec.get("catalogue") or {}
    ranges = {"ctor": 0, "copy_ctor": 1, "options_ctor": 2, "assign": 3,
              "immutable_ctor": 4, "build_dboptions": 6, "type_map_builder": 7}
    for key, idx in ranges.items():
        _name, start, stop = WINDOWS[idx]
        want = "0x%x..0x%x" % (start, stop)
        if cat.get(key + "_range") != want:
            fail("records.json catalogue %s_range != %s: %r"
                 % (key, want, cat.get(key + "_range")))
    fields = (rec.get("field_map") or {}).get("fields") or []
    lrs = [f for f in fields if f.get("name") == "log_readahead_size"]
    if len(lrs) != 1:
        fail("records.json field_map has %d log_readahead_size entries, "
             "expected 1" % len(lrs))
    elif (lrs[0].get("offset"), lrs[0].get("size"),
          lrs[0].get("default")) != ("+0x220", 8, 0):
        fail("records.json log_readahead_size field wrong: %r" % (lrs[0],))
    census = rec.get("call_census") or {}
    for vaddr, want_n in EXPECTED_CALLS.items():
        got = census.get("0x%x" % vaddr)
        if got is None:
            fail("records.json call_census missing %#x" % vaddr)
            continue
        if len(got.get("direct_calls") or []) != want_n:
            fail("records.json call_census %#x != %d calls"
                 % (vaddr, want_n))
        if got.get("tail_jumps") or got.get("qword_hits_file_offsets"):
            fail("records.json call_census %#x has tail jumps or qword "
                 "hits" % vaddr)
    disp = rec.get("displacement_census") or {}
    if ((disp.get("disp_0x220") or {}).get("instructions") != 633
            or (disp.get("disp_0x220") or {}).get("functions") != 232):
        fail("records.json displacement_census disp_0x220 != 633/232")
    if ((disp.get("disp_0x1a0") or {}).get("instructions") != 681
            or (disp.get("disp_0x1a0") or {}).get("functions") != 288):
        fail("records.json displacement_census disp_0x1a0 != 681/288")
    lits = rec.get("literals") or {}
    if lits.get("log_readahead_size_string") != "0x43d7dc (18 bytes + NUL)":
        fail("records.json literals log_readahead_size_string wrong")
    host = lits.get("hostname_default") or ""
    if "0x4342d1" not in host or "0x64fee88" not in host:
        fail("records.json literals hostname_default wrong: %r" % host[:60])
    if len(rec.get("open_unknowns") or []) != 4:
        fail("records.json open_unknowns != 4")
    if ((rec.get("model") or {}).get("file")
            != "tools/dboptions_log_readahead_size_115.py"):
        fail("records.json model file wrong")
    if ((rec.get("tests") or {}).get("file")
            != "tests/test_dboptions_log_readahead_size_115.py"):
        fail("records.json tests file wrong")


def check_relocations_exact(fresh_relocs):
    """Exact-match the committed relocations.txt against fresh readelf.

    The old check only looked for one hardcoded relocation string, so
    relocations.txt was never read and an empty file passed. Every
    committed record must now appear in the fresh output, and each
    pinned offset must resolve to exactly that one record.
    """
    committed = data_lines(os.path.join(HERE, "relocations.txt"))
    if not committed:
        fail("relocations.txt has no relocation records "
             "(empty or comment-only)")
        return

    def norm(line):
        return " ".join(line.split())

    fresh_lines = {norm(line) for line in fresh_relocs.splitlines()}
    pinned = {}
    for line in committed:
        n = norm(line)
        if n not in fresh_lines:
            fail("relocations.txt record missing from fresh readelf: "
                 + line[:60])
        pinned.setdefault(n.split()[0], []).append(n)
    for off, recs in pinned.items():
        hits = [line for line in fresh_lines
                if line.split() and line.split()[0] == off]
        if len(hits) != len(recs):
            fail("relocation offset %s: %d fresh record(s), %d committed"
                 % (off, len(hits), len(recs)))


def main():
    data = open(BIN_ABS, "rb").read()
    segs = segments(data)

    # 1. artifact digest
    art = json.load(open(os.path.join(ROOT, "provenance", "artifacts.json")))
    want = None
    for a in art.get("files", []):
        if a.get("path") == "artifacts/node/115/hl-node":
            want = a.get("sha256")
    if want != DIGEST:
        fail("provenance digest mismatch: %r" % want)
    if hashlib.sha256(data).hexdigest() != DIGEST:
        fail("binary digest mismatch")

    # 2. manifest
    manifest = open(os.path.join(HERE, "MANIFEST.sha256")).read().splitlines()
    for line in manifest:
        if not line.strip():
            continue
        m = re.match(r"^([0-9a-f]{64})  (.+)$", line)
        if not m:
            fail("manifest line malformed: %r" % line)
            continue
        path = os.path.join(HERE, m.group(2))
        if not os.path.exists(path):
            fail("manifest file missing: " + m.group(2))
            continue
        actual = hashlib.sha256(open(path, "rb").read()).hexdigest()
        if actual != m.group(1):
            fail("manifest hash mismatch: " + m.group(2))

    # 3. excerpt regeneration
    for name, start, stop in WINDOWS:
        fresh = objdump(["-d", "--start-address=" + hex(start),
                         "--stop-address=" + hex(stop)])
        saved = open(os.path.join(HERE, name)).read()
        if fresh != saved:
            fail("excerpt mismatch on regeneration: " + name)

    # 4. fixed samples + seeded random gate spots vs objdump AND raw binary
    excerpts = []
    for name, _s, _e in WINDOWS:
        excerpts += parse_excerpt(os.path.join(HERE, name))
    by_addr = dict(excerpts)
    samples = list(FIXED_SAMPLES)
    rng = random.Random(115)
    picks = rng.sample(excerpts, 3)
    samples += [(a, b) for a, b in picks]
    for vaddr, expect in samples:
        off = v2o(segs, vaddr)
        if off is None:
            fail("no file offset for %#x" % vaddr)
            continue
        if data[off:off + len(expect)] != expect:
            fail("raw binary mismatch at %#x" % vaddr)
        if by_addr.get(vaddr) != expect:
            fail("excerpt mismatch at %#x" % vaddr)
    print("gate spots: " + ", ".join(hex(a) for a, _b in picks))

    # 5. FDE ranges
    frames = objdump(["--dwarf=frames"])
    fdes = {}
    for m in re.finditer(r"FDE cie=\S+ pc=([0-9a-f]+)\.\.([0-9a-f]+)", frames):
        fdes[int(m.group(1), 16)] = int(m.group(2), 16)
    for name, start, stop in WINDOWS:
        if fdes.get(start) != stop:
            fail("FDE mismatch for %s: %#x..%#x" % (name, start, stop))
    # frames.txt lines must all appear in the fresh frames output.
    check_frames_exact(frames)

    # 5b. records.json pinned claims
    check_records()

    # 6. census reproduction
    sys.path.insert(0, HERE)
    import census as C
    calls, tails, hits, _slots = C.scan()
    for t, want_n in EXPECTED_CALLS.items():
        if len(calls[t]) != want_n:
            fail("calls for %#x != %d: %d" % (t, want_n, len(calls[t])))
    if any(tails.values()) or any(hits.values()):
        fail("unexpected tail jumps or qword hits")
    totals, by_func = C.disp_census()
    if totals[0x220] != 633 or len(by_func[0x220]) != 232:
        fail("disp 0x220 census != 633/232: %d/%d"
             % (totals[0x220], len(by_func[0x220])))
    if totals[0x1A0] != 681 or len(by_func[0x1A0]) != 288:
        fail("disp 0x1a0 census != 681/288: %d/%d"
             % (totals[0x1A0], len(by_func[0x1A0])))

    # 7. model constants
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    import dboptions_log_readahead_size_115 as model
    if model.LOG_READAHEAD_SIZE_OFFSET != 0x220:
        fail("model DBOptions offset wrong")
    if model.LOG_READAHEAD_SIZE_IMMUTABLE_OFFSET != 0x1A0:
        fail("model ImmutableDBOptions offset wrong")
    if model.LOG_READAHEAD_SIZE_DEFAULT != 0:
        fail("model default wrong")
    if model.CONFIGOPTIONS_FILE_READAHEAD_SIZE_DEFAULT != 0x80000:
        fail("model ConfigOptions +0x30 default wrong")
    if model.CONFIGOPTIONS_SANITY_LEVEL_DEFAULT != 0xFF:
        fail("model ConfigOptions +0x2c default wrong")
    if model.OPTION_TYPE_INFO.get("log_readahead_size") != 0x1A0:
        fail("model map log_readahead_size wrong")
    if model.OPTION_TYPE_INFO.get("best_efforts_recovery") != 0x1B8:
        fail("model map best_efforts_recovery wrong")
    if model.OPTION_TYPE_INFO.get("max_bgerror_resume_count") != 0x1BC:
        fail("model map max_bgerror_resume_count wrong")
    if model.CONFIGURABLE_DBOFFSET != 0x2D8:
        fail("model Configurable DBOptions embed wrong")
    if model.CONFIGURABLE_IMMUTABLE_OFFSET != 0x98:
        fail("model Configurable ImmutableDBOptions embed wrong")
    if len(model.OPEN_UNKNOWNS) != 4:
        fail("model open unknowns != 4")
    if model.DBOptions().write_dbid_to_manifest is not None:
        fail("model +0x21b should be unwritten (None)")

    # 8. relocation records (exact-match against relocations.txt)
    relocs = subprocess.run(["readelf", "-r", BIN_ABS], capture_output=True,
                            text=True, check=True).stdout
    check_relocations_exact(relocs)

    # 9. data literals
    def lit(vaddr, want_bytes, what):
        off = v2o(segs, vaddr)
        if off is None or data[off:off + len(want_bytes)] != want_bytes:
            fail("literal wrong: " + what)
    lit(0x458E70, struct.pack("<Q", 0x00000010FFFFFFFF),
        "max_open_files/max_file_opening_threads at 0x458e70")
    lit(0x4594F0, struct.pack("<Q", 0xFFFFFFFF00000002),
        "max_background_jobs/compactions at 0x4594f0")
    lit(0x459148, struct.pack("<Q", 0x0000025800000258),
        "stats periods at 0x459148")
    lit(0x451490, struct.pack("<QQ", 0, 1048576),
        "compaction_readahead/random_access at 0x451490")
    lit(0x4517A0, struct.pack("<QQ", 1048576, 100),
        "write batch group/yield at 0x4517a0")
    lit(0x446696, b"\n  ", "persist delimiter at 0x446696")
    lit(0x43D7DC, b"log_readahead_size\x00", "name string at 0x43d7dc")
    lit(0x4342D1, b"__hostname__\x00", "db_host_id default at 0x4342d1")
    lit(0x44B4DA, b"avoid_unnecessary_blocking_io\x00", "avoid name string")
    lit(0x44A4EA, b"write_dbid_to_manifest\x00", "write_dbid name string")
    lit(0x4310FA, b"best_efforts_recovery\x00", "best_efforts name string")
    lit(0x43D7EF, b"max_bgerror_resume_count\x00", "max_bgerror name string")
    lit(0x433299, b"max_open_files\x00", "max_open_files name string")

    # 10. model tests
    out = subprocess.run([sys.executable,
                          os.path.join(ROOT, "tests",
                                       "test_dboptions_log_readahead_size_115.py")],
                         capture_output=True, text=True)
    if out.returncode != 0 or "tests passed" not in out.stdout:
        fail("model tests failed: " + out.stdout + out.stderr)

    if FAILS:
        print("%d CHECK(S) FAILED" % len(FAILS))
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
