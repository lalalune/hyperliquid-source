# RE-010 #3919 Exchange modify admission on a returning clock

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference and working tree 60ec7a248f7f44130c846f712942d8bd621179e3. MIT.

## Reproduce

From root with Rust 1.95.0, GNU binutils 2.42, Python 3 and cached dependencies

    p=research/work-items/RE-010-node115-modify-window-admission/clock-return
    BASELINE=1 bash "$p/run.sh" >work/return.log
    cmp "$p/offline.log" work/return.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    cargo test --locked --offline --manifest-path src/node115-modify-window-admission/Cargo.toml

BASELINE=1 captures the foundation source and object fingerprints at the
reference revision. Omit it for a live check independent of that fingerprint.
Only local Rust runs. Cargo uses node115-base/Cargo.lock for vendored
Chrono 0.4.38. The fresh target directory under work retains both objects.

## Evidence

Change types: non-ui

Proof of change: the registered foundation period-counter artifact and
current source disagree. Rebuilding PeriodCounter::record gives 490 bytes,
with 72 10 at +0x1bc bypassing the timestamp copy on regression. The
independent window.rs gives 491 bytes matching the complete target FDE
[0x420bdc0,0x420bfab) and the historical body digest. No shared edits.
The foundation owner should restore the unconditional store and replay
RE-001-node115-period-counter-identity. Count this as an alternative for
node115-fp-foundation-period-counter-420bdc0, zero incremental coverage.

At unrebased ELF VAs 0x5591722 and 0x559173f both calls use RELATIVE
slot 0x64e5130 and the same stack timestamp. The second state starts
24 bytes later. Both division paths in the callee join at 0x420bf7b,
writing count and all 12 timestamp bytes before SETBE. OR then JE at
0x5591745 skips both saturating charges on dual rejection. Returning
from 60 to 120 seconds therefore resets both 60-second counters even
after a rejected rollback. Holding the old timestamp would reject again.

Test results: two independent rustc invocations agree, one of one complete
helper bodies raw equal, zero masks, text relocations or calls. A one-bit
store destination change fails comparison. The compiled helper supplies
both decisions and saved states for 576 comparisons with Admission::apply,
covering narrow and wide division, epoch clamp, maximum counts and
unequal limits. Six crate tests pass. Runtime logs in offline.log include
both object results, raw target bytes, caller slice and rollback sequence.

## Limitations

Packed fixtures use zero low flag bits and compare calendar fields at
the logical boundary. No claim for invalid dates or zero divisors.
Only the indicated slice of caller FDE [0x5591630,0x5591cd3) is checked.
No placement, unwind, whole ELF or gate claim. Next trace which other
paired callers charge the same counters on a returning clock.
