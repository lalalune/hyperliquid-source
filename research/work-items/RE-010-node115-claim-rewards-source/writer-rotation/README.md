# RE-010 #3924 claimRewards writer rotation

Action-dispatch, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 60ec7a248f7f44130c846f712942d8bd621179e3 delegated selection.
Independent MIT WriterSlot::rotation in src/node115-claim-rewards/writer.rs
now computes replacement decisions for enabled slots.

## Reproduce

Linux x86-64 root, Python 3.12.3, Capstone 5.0.7, binutils 2.42,
rustc 1.95.0. Only independent Rust runs. tests.log strips checkout
prefixes and trailing spaces.

~~~sh
set -eo pipefail
p=research/work-items/RE-010-node115-claim-rewards-source
s=src/node115-claim-rewards
for mode in '' --release; do cargo test --offline --locked --manifest-path $s/Cargo.toml $mode; done
python3 -B $p/verify.py | diff $p/verification.json -
for x in immediate-writer writer-rotation; do
  python3 -B $p/$x/replay.py | diff $p/$x/static.log -
done
sha256sum -c $p/MANIFEST.sha256
~~~

## Evidence

ELF VAs. static.log includes the earlier immediate-writer replay.
0x4e3c5e0 calls through 0x64e0f80 into [0x1546570,0x15466f3).
Only +168 equal to one reads +169 and calls via 0x64e0f58 into
[0x1567ad0,0x1567b94). Seconds at sample+4 at or above 921600
take the first failure. Below that, multiplication by 0x91a2b3c5
and shift by 43 form the hour before a second failure at 90000.
Hour mismatch goes directly to replacement. Otherwise +152 must
match the sample date to keep the slot. Daily ignores seconds.
The unchanged result stores the high-bit sentinel at result+8.
Replacement stores date and mode at +0 and +4. Daily leaves +5
unspecified, represented by zero locally. 0x4e3c69d..0x4e3c6bc
installs these fields after backend construction.

## Results and limitations

23 tests per profile. Both builds match 540024/540024 outcome bytes
against the branch model, including noncanonical mode 2 and hour 24
without asserting reachable states. Flipping multiplier bit 16 changes
40 outcomes. Using hourly mode zero changes 352816. Both native error
exits project to panic. No claim about panic text, unwind, disabled slot
storage, backend construction or persistence. No compiled byte comparison,
normalization, registration or gate requested. Next resolve the candidate
name descriptors and connect selection to immediate line delivery.
