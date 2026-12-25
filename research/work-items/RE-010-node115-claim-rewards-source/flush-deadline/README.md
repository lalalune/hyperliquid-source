# RE-010 #3924 claimRewards flush deadline

Action-dispatch, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8a4beaa6bec72d10458235d596921d729b3b6359 required an external
decision for every line. Independent MIT Rust LedgerBackend::submit_timed
in src/node115-claim-rewards/writer.rs now supplies this decision and
updates last_flush on the actual submission path.

## Reproduce

Linux x86-64, crate lockfile and tool versions in static.log. Run from
repository root. Only independent Rust executes, with synthetic write
failures and no external IO.

~~~sh
set -eo pipefail
c=src/node115-claim-rewards
d=research/work-items/RE-010-node115-claim-rewards-source
for mode in '' --release; do cargo test --locked --offline --manifest-path $c/Cargo.toml $mode; done
python3 -B $d/verify.py | diff $d/verification.json -
for x in immediate-writer writer-rotation rolling-ledger backend-prepare lazy-buffer post-flush line-submit flush-deadline; do
  python3 -B $d/$x/replay.py | diff $d/$x/static.log -
done
for x in . backend-prepare lazy-buffer post-flush line-submit flush-deadline; do sha256sum -c $d/$x/MANIFEST.sha256; done
~~~

## Evidence

static.log retains ELF VA bytes, FDE hashes, relative slot resolutions
and calendar tables. The call at 0x14c383f resolves to the full FDE
[0x154ce40,0x154cfe0). A zero date at timer +8 branches directly to
0x154cfbe, bypassing interval conversion. Otherwise 0x15ed960 converts
the double at +0 to seconds and nanos. The multiply and carry at
0x154ce95..0x154ceb8 saturate the total at signed 64-bit maximum.
0x162a9a0 shifts time and 0x16290d0 advances the packed date by whole
days. The clamp bounds the day carry within both range guards for valid
samples. A rejected date selects the maximum sample at 0x4679d0.
Signed date then unsigned seconds and nanos compare strictly against
now. Equality returns zero. The true branch copies all twelve bytes
before the caller attempts its drain at 0x14c3854.

## Results and limitations

The probe submits one short line to a fresh synthetic buffer and forces
EIO. It checks retained bytes, call count and timestamp. The oracle uses
exact rational rounding and searches the binary's 400-year start offsets,
independent of Rust's year loop. Years -400 through 400 and three extreme
years exercise ordinary and leap seconds, nine intervals including both
clamp paths, equal and adjacent deadlines, midnight and initial bypass
with a negative interval. Both builds matched 58692/58692. Inclusive
comparison, unsigned date, missing clamp and skipping timestamp updates
on failure changed 19318, 2354, 3208 and 21690 outcomes. tests.log records
31 passing tests per build. No malformed samples, panic equivalence, real
file effects, layout, code identity, masks, registration or gate claimed.
Next connect timed submission and the separate post flag directly through
ImmediateWriter::write_rolling, checking two drain attempts after failure.
