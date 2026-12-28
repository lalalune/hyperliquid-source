"""Offline comparison of three RocksDB windows and the refresh decision pins."""
import csv
import hashlib
import json
from pathlib import Path
import struct


EXPECTED_README_MD_EXACT = ['# RE-001 · #17633 · RocksDB cache refresh and skipped collections', '', '**Foundation dependency, Linux x86-64 node #115.** SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Base `f07bae8005c2feb18ad2973ad16e37c4c02fdd91`. This revision', 'includes #17634, which fixed the dword increment. It still preserves stale', 'copies after a refresh and selects the wrong path on ordinary clock samples.', 'This packet supersedes the timing, branch and snapshot field inferences in', '[the initial packet](../RE-001-refresh-callee-8a0-115/README.md).', 'Its raw disassembly and original negative results remain intact.', '', '## Static evidence', '', '[The 49 instruction pins](pins.tsv) use original ELF virtual addresses.', '[Raw checks](static.log) compare three complete FDE intervals with the', 'previously linked RocksDB objects. The executable PT_LOAD maps', 'VA 0x1419300 to file offset 0x1418300. [Frame records](../RE-001-refresh-callee-8a0-115/frames.txt)', 'and the local FDE index agree on these half-open ranges.', '', '| Function | ELF VA | File offset | Source-linked packet and byte offset | Raw equal |', '| --- | --- | --- | --- | ---: |', '| [SkippedCollection](../RE-001-refresh-callee-8a0-115/bump_counter.txt) | 0x5eee570..0x5eee57c | 0x5eed570 | [text-tail](../RE-002-node115-rocksdb-snappy-text-tail/README.md) +267629 | 12/12 |', '| [BeginCollection](../RE-001-refresh-callee-8a0-115/filler.txt) | 0x5eef380..0x5eef853 | 0x5eee380 | [source-link](../RE-002-node115-rocksdb-snappy-source-link/README.md) +1540474 | 1235/1235 |', '| [CollectCacheEntryStats](../RE-001-refresh-callee-8a0-115/main.txt) | 0x5eef8a0..0x5eefd49 | 0x5eee8a0 | [source-link](../RE-002-node115-rocksdb-snappy-source-link/README.md) +1541782 | 1193/1193 |', '', 'The linked records identify `25dac13516458d4d-internal_stats.o` and', 'reference the public librocksdb-sys 0.11.0+8.1.1 source. The local', 'crate archive SHA-256 was', '`d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e`.', 'The following source locations were checked directly against that archive.', '', '- `rocksdb/db/internal_stats.cc` lines 658–677, 690–712, 768–786', '  establish interval parameters, the two updates and the inverted caller', '  flag. The [caller census](../RE-001-refresh-callee-8a0-115/callers.tsv)', '  includes 0x5d7e0d7, 0x5ef03d5 and 0x5ef9565.', '- `rocksdb/cache/cache_entry_stats.h` lines 67–101 specify the clock', '  units, conditional collection and publication.', '- `rocksdb/db/internal_stats.h` lines 469–487 identify the adjacent', '  unsigned dwords and the one field preserved by Clear.', '', '## Decision and writeback', '', '1. For a zero low flag byte the interval starts at 180,000,000 microseconds', '   with factor 500. Otherwise it starts at 10,000,000 with factor 10.', '   When the previous end exceeds the previous start, 0x5eefad0..0x5eefade', '   takes the low 64 bits of duration times factor. The unsigned', '   `cmp %rax,%rbp` and `cmovb %rax,%rbp` select the larger interval.', '2. Subtract the prior end from the first clock reading modulo 2^64.', '   At 0x5eef98c `jae` skips if the interval is at least this age.', '   At 0x5eefaf7 the other dispatch path uses `jb` to collect only if', '   the interval is smaller. For previous timestamps 100 and 120 with a', '   foreground call, 10,000,120 skips and 10,000,121 collects.', '3. On skip the call at 0x5eefb04 reaches `addl` at 0x5eee574.', '   The count wraps at 2^32 without changing the sequence or start time.', '   On collection the call at 0x5eef9b1 reaches the scratch clear at', '   0x5eef3e1. The qword from scratch+0x120 is copied to snapshot+0x120', '   at 0x5eef438. Only the lower dword is restored with sequence+1 at', '   0x5eef500. The upper dword at +0x124 stays zero.', '4. RCX holds the first clock sample. BeginCollection saves it in R15', "   at 0x5eef386 and stores it at +0x128 at 0x5eef4f2. This is the model's", '   legacy snapshot field `head`. The input state field `head` represents', '   the separate clock pointer. At 0x5eefbd8 and 0x5eefc46 the pair of', '   dwords moves from working+0x120 to published+0x120.', '', '## Reproduce', '', 'Run from the repository root with the retained target and prior packets.', 'The offline check used Darwin 25.6.0 arm64, Python 3.12.14 and GNU', 'readelf 2.47.20260726. The controls require Git history at the base and', 'write temporary Python fixtures only. No captured binary is executed.', '', '```sh', 'p=research/work-items/RE-001-i17633-pair23-A-rocksdb-refresh', 'readelf -Wl artifacts/node/115/hl-node | grep LOAD', 'python3 -B "$p/check.py" | diff -u "$p/static.log" -', 'python3 -B tests/test_refresh_callee_8a0_115.py', 'python3 -B "$p/controls.py" | diff -u "$p/tests.log" -', '(cd "$p" && shasum -a 256 -c MANIFEST.sha256)', '```', '', 'The isolated run passed the candidate source root as the optional', 'argument to controls.py. With the archive in the Cargo cache, inspect', 'the source independently with these commands.', '', '```sh', 'crate=librocksdb-sys-0.11.0+8.1.1', 'archive=$(echo "${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/"$crate.crate")', 'shasum -a 256 "$archive"', 'tar -xOf "$archive" "$crate/rocksdb/cache/cache_entry_stats.h" | sed -n \'67,101p\'', 'tar -xOf "$archive" "$crate/rocksdb/db/internal_stats.h" | sed -n \'469,487p\'', 'tar -xOf "$archive" "$crate/rocksdb/db/internal_stats.cc" | sed -n \'658,677p;690,712p;768,786p\'', '```', '', '## Results and limits', '', '[Offline output](tests.log) and [counts](results.json) record 157', 'passing checks. New tests fail on the base. Six model mutations and two', 'pin mutations fail at their expected checks. A skip, collection and skip', 'publish counts 1, 0, 1. The merged test in #17634 preserved the previous count', 'on collection, contradicting the cleared upper dword.', '', 'This corrects the existing Python model. All 2,440 dependency bytes were', 'already registered. No normalization, new coverage, Rust build, whole-node', 'equivalence, native execution or gate change is claimed. Clock readings', 'and cache callbacks remain supplied by fixtures. A missing snapshot', 'continues to represent unmodelled contents. The next question is which', 'downstream stats encoders consume the copied sequence and skipped count.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['730f8d4e511f1037dcf201bc1a877bd78718bf2b01e65f7d48d6760cc91997fd  README.md', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'a62b888393c89114419d85082084b850d66fc799df62f6af879e93d7305a5b04  controls.py', 'd22f2d2ac571a6d1fe4bac318b0b995b816cfb1b6ae6cb2c6711d2e13f02af38  pins.tsv', 'a81f907b0db3d921489de61811526a0d3adeac6a7af5e1aa51d2a419d1d3fe7e  results.json', '1918d84ea86233bb44298ed7aed28bde827839a8509bbf39066ffcd3a0f4d235  static.log', '2cdb30b03c6885b1a5e3cdcf0163064722db2741416e8df555bd08649cd2edc1  tests.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

from pathlib import Path as _ExactPath
_exact_dir = _ExactPath(__file__).resolve().parent
if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
    raise AssertionError('README.md exact mismatch')
if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
    raise AssertionError('MANIFEST.sha256 exact mismatch')

def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(ok, what):
    if not ok:
        raise ValueError(what)


packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
windows = (
    ("text-tail", 0x5eee570, 0x5eee57c, 267629, "SkippedCollection"),
    ("source-link", 0x5eef380, 0x5eef853, 1540474, "BeginCollection"),
    ("source-link", 0x5eef8a0, 0x5eefd49, 1541782, "CollectCacheEntryStats"),
)
with target.open("rb") as elf:
    check(hashlib.file_digest(elf, "sha256").hexdigest() == digest, "wrong ELF")
    print("node115", digest)
    elf.seek(0)
    hdr = elf.read(64)
    phoff, = struct.unpack_from("<Q", hdr, 32)
    size, count = struct.unpack_from("<HH", hdr, 54)
    text = []
    for i in range(count):
        elf.seek(phoff + i * size)
        kind, flags, offset, addr, _, length = struct.unpack("<IIQQQQ", elf.read(40))
        if kind == 1 and flags & 1:
            text.append((addr, addr + length, offset))
    with (packet / "pins.tsv").open() as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    matched = 0
    total = 0
    for group, start, end, src, symbol in windows:
        [off] = [pos + start - a for a, b, pos in text if a <= start < end <= b]
        elf.seek(off)
        raw = elf.read(end - start)
        base = Path("research/work-items") / ("RE-002-node115-rocksdb-snappy-" + group)
        with (base / "linked-comparison.json").open() as records:
            [entry] = [json.loads(line.rstrip(",\n")) for line in records
                       if f'"start":{start},' in line]
        check((entry["end"], entry["offset"], entry["sha256"]) ==
              (end, src, sha(raw)), symbol + " bounds or hash")
        check(symbol in entry["builds"][0]["symbol"], symbol)
        with (base / "linked-code.bin").open("rb") as linked:
            linked.seek(src)
            check(linked.read(len(raw)) == raw, symbol + " source-linked mismatch")
        n = 0
        for row in rows:
            va = int(row["va"], 16)
            if start <= va < end:
                want = bytes.fromhex(row["hex"])
                check(want and raw[va-start:va-start+len(want)] == want, row["va"])
                n += 1
        print(symbol, hex(start), hex(off), len(raw), sha(raw), n, "pins")
        matched += n
        total += len(raw)
    check(matched == len(rows) == 49, "incomplete pins")
    print(total, "raw source-linked bytes equal,", matched, "pins match")
