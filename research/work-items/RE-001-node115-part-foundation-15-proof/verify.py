"""Static comparison of the expanded begin prefix with the offline Rust adapter."""
import hashlib
import itertools
from pathlib import Path
import subprocess
import sys

import capstone

sys.path.insert(0, "tools")
from foundation_lsda_call_site import TARGET, parse_sections, walk_eh_frame

EXPECTED_OFFLINE_LOG_EXACT = ['Linux x86_64', 'rustc 1.95.0 (59807616e 2026-04-14)', 'cargo 1.95.0 (f2d3ce0bd 2026-03-21)', 'RE-001 #3906 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 Python 3.12.3 capstone 5.0.7', 'FDE 0x5a06600 0x5a07eb6 72ae4b6f83000868dd11ffa25ebb6737f1a8437a3b8b0e3198f923a6616645fc', 'FDE 0x5483f50 0x5484663 85252fe6edfb067489a7ed901db30048288157d2e2ef27f4be9a3a3901517f37', '140 instructions checked including wrapper call and both division arms', 'rejected 498b08 mirror source changed', '    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.01s', '3600 static arithmetic vs Rust bucket and flag comparisons passed', '   Compiling node115-checkpoint-clock-text v0.1.0 (/var/tmp/hl115/part-foundation-15/tree/src/node115-checkpoint-clock-text)', '    Finished `test` profile [unoptimized + debuginfo] target(s) in 1.02s', '     Running unittests src/lib.rs (src/node115-checkpoint-clock-text/target/debug/deps/node115_checkpoint_clock_text-f17cedec10608bec)', '', 'running 4 tests', 'test parse_tests::reads_the_selected_checkpoint_clock_words ... ok', 'test parse_tests::rejects_values_outside_the_canonical_checkpoint_boundary ... ok', 'test tests::retains_the_display_domain ... ok', 'test tests::renders_checkpoint_words_with_literal_t ... ok', '', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/civil_items.rs (src/node115-checkpoint-clock-text/target/debug/deps/civil_items-2f85ea94e6632e63)', '', 'running 2 tests', 'test separators_and_the_fraction_have_distinct_boundaries ... ok', 'test variable_width_and_trim_items_produce_the_same_staged_words ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/compact_clock_read.rs (src/node115-checkpoint-clock-text/target/debug/deps/compact_clock_read-ae5c181668ea93c2)', '', 'running 1 test', 'test materialized_clock_read_preserves_both_full_native_words ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/expanded.rs (src/node115-checkpoint-clock-text/target/debug/deps/expanded-10c4329f0cf865de)', '', 'running 3 tests', 'test epoch_floor_leap_bias_and_wide_division ... ok', 'test guard_precedes_mirror_and_zero_divisor_follows_it ... ok', 'test stale_input_is_still_mirrored_and_bucketed ... ok', '', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/extended_year_ingress.rs (src/node115-checkpoint-clock-text/target/debug/deps/extended_year_ingress-664eb1ba632feba3)', '', 'running 2 tests', 'test checks_range_leap_days_and_required_sign_before_staging ... ok', 'test stages_signed_years_and_year_zero_with_their_native_flags ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/ingress.rs (src/node115-checkpoint-clock-text/target/debug/deps/ingress-e05d5c838183c263)', '', 'running 4 tests', 'test decoded_stage_checks_height_and_updates_both_clocks_together ... ok', 'test stages_long_fractions_without_rounding_either_clock ... ok', 'test text_maps_to_native_clock_words_on_selected_paths ... ok', 'test unsupported_text_has_no_clock_projection ... ok', '', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/replay.rs (src/node115-checkpoint-clock-text/target/debug/deps/replay-2c27569d7bcfbe51)', '', 'running 2 tests', 'test rotates_only_on_a_strictly_later_replay_clock ... ok', 'test packed_date_word_is_compared_as_signed ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '   Doc-tests node115_checkpoint_clock_text', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = Path(TARGET).read_bytes()
assert hashlib.sha256(image).hexdigest() == digest
print("RE-001 #3906 #115", digest, "Python", sys.version.split()[0], "capstone", capstone.__version__)
sections = {s["name"]: s for s in parse_sections(image)}
frame = sections[".eh_frame"]
off = frame["offset"]
_, fdes = walk_eh_frame(image[off:off + frame["size"]], frame["va"])
text = sections[".text"]
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True
ins = {}
for start, end in [(0x5a06600, 0x5a07eb6), (0x5483f50, 0x5484663)]:
    assert [f["end"] for f in fdes if f["entry"] == start] == [end]
    assert text["va"] <= start < end <= text["va"] + text["size"]
    offset = text["offset"] + start - text["va"]
    body = image[offset:offset + end - start]
    print("FDE", hex(start), hex(end), hashlib.sha256(body).hexdigest())
    stop = 0x5a067b2 if start == 0x5a06600 else 0x548424a
    for i in decoder.disasm(body[:stop-start], start):
        ins[i.address] = i
    assert i.address + i.size == stop

ranges = [(0x5a06788, 0x5a067b2), (0x5483f50, 0x548417d), (0x5484231, 0x548424a)]
rows = []
for lo, hi in ranges:
    while lo < hi:
        i = ins[lo]
        rows.append(f"{lo:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
        lo += i.size
    assert lo == hi
listing = "\n".join(rows) + "\n"
assert listing == (packet / "disassembly.txt").read_text()
for site, mnemonic, target in [
    (0x5a067ad, "call", 0x5483f50), (0x5483fac, "jmp", 0x5483fd3),
    (0x548400b, "je", 0x5484024), (0x5484014, "jne", 0x5484024),
    (0x548401e, "jne", 0x54845ff), (0x5484058, "jg", 0x548407f),
    (0x54840f5, "je", 0x5484231), (0x548410a, "jbe", 0x5484113),
    (0x548423f, "ja", 0x548410c), (0x5484245, "jmp", 0x5484113),
    (0x5484177, "jbe", 0x548452e),
]:
    assert ins[site].mnemonic == mnemonic and ins[site].operands[0].imm == target
print(len(rows), "instructions checked including wrapper call and both division arms")


def check_source(i):
    if (i.mnemonic, i.op_str) != ("mov", "rcx, qword ptr [r9]"):
        raise ValueError("mirror source changed")


mirror = ins[0x5484036]
check_source(mirror)
bad = bytearray(mirror.bytes)
bad[-1] ^= 1  # change the base from r9 to r8
try:
    check_source(next(decoder.disasm(bytes(bad), mirror.address)))
except ValueError as e:
    print("rejected", bad.hex(), e)
else:
    raise AssertionError("corrupt source accepted")


def imm(at):
    return ins[at].operands[-1].imm


def native_ms(date, sec, nano):
    # Translate the reciprocal products and shifts in the selected static slice.
    year = (date if date < 2**31 else date - 2**32) >> imm(0x548404b)
    prior = year - 1
    cycles = 0
    if year <= 0:
        cycles = 1 + ((1-year) * imm(0x5484062) >> imm(0x5484069))
        prior += cycles * imm(0x548406f)
    century = prior * imm(0x5484095) >> imm(0x54840a3)
    days = (date >> imm(0x548407f)) & imm(0x5484082)
    days += cycles * (imm(0x5484079) - 2**32)
    days += (prior * imm(0x5484089) >> imm(0x548408f)) - century + (century >> imm(0x54840ac))
    days += imm(0x54840b3) - 2**32
    ms = (days * imm(0x54840ba) + sec) * imm(0x54840d1)
    return max(0, ms + (nano * imm(0x54840c6) >> imm(0x54840cd)))


work = Path("work/f15-build")
crate = "src/node115-checkpoint-clock-text/Cargo.toml"
subprocess.run(["cargo", "+1.95.0", "build", "-j2", "--locked", "--offline",
                "--manifest-path", crate, "--target-dir", work], check=True)
subprocess.run(["rustc", "+1.95.0", "--edition=2024", packet / "probe.rs",
                "-L", f"dependency={work}/debug/deps", "--extern",
                f"node115_checkpoint_clock_text={work}/debug/libnode115_checkpoint_clock_text.rlib",
                "-o", work / "probe"], check=True)
inputs, expected = [], []
for year, ordinal, sec, nano, divisor in itertools.product(
    [-262143, -400, 0, 1, 1969, 1970, 2000, 2100, 2400, 262142],
    [1, 60, 365], [0, 86399], [0, 999999, 1000000, 1001000000, 1999999999],
    [1, 1000, 2**32, 2**64-1],
):
    date = ((year << 13) | (ordinal << 4) | 7) & 0xffffffff
    q = native_ms(date, sec, nano) // divisor
    for old in [0, q, q+1]:
        inputs.append(f"{date} {sec} {nano} {divisor} {old}\n")
        expected.append(f"{max(old,q)} {int(q > old)}")
out = subprocess.run([work / "probe"], input="".join(inputs), text=True, capture_output=True, check=True)
for case, result, want in zip(inputs, out.stdout.splitlines(), expected, strict=True):
    assert result == want, (case, result, want)
print(len(inputs), "static arithmetic vs Rust bucket and flag comparisons passed")
