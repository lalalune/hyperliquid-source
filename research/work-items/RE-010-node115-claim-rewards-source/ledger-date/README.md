# RE-010 #3924 claimRewards packed event calendar

Action-dispatch, Linux x86-64 node #115, ELF virtual addresses.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 44bd7cef05220855a2d7d6da98868adbf385129f had standalone time
display and a caller-supplied calendar. Independent MIT date.rs and
ledger.rs in src/node115-claim-rewards now supply encode_state_ledger
directly to ImmediateWriter::write. The older injectable API remains.

## Reproduce

Offline root, Python 3.12.3, Capstone 5.0.7, binutils 2.42 and rustc
1.95.0. Only reconstructed code runs. tests.log strips root paths
and trailing whitespace. replay.py compiles date.rs with a formatting
driver twice using ThinLTO and catches intentional bounds panics.

```sh
set -eo pipefail
p=research/work-items/RE-010-node115-claim-rewards-source
d=src/node115-claim-rewards
for mode in '' --release; do cargo test --offline --locked --manifest-path $d/Cargo.toml $mode; done
python3 -B $p/verify.py | diff $p/verification.json -
for x in account-credit event-quantity event-label event-record event-delivery immediate-writer ledger-json ledger-time ledger-date; do
  python3 -B $p/$x/replay.py | diff $p/$x/static.log -
done
sha256sum -c $p/MANIFEST.sha256
```

## Evidence and results

0x57a6f23 calls via 0x64e1158 before T and the clock tail transfer.
See ledger-json for the field at +232 and ledger-time for +236.
Full FDE [0x1628bc0,0x1628dcf) takes signed year from bits 13..31
and index from 3..12. At 0x1628bf1 the byte table at 0x46bfcb
supplies an adjustment. At 0x1628d17 the sum contains month above
bit 5 and day in bits 1..5. Month lengths with a flag for short
February independently regenerate 733/733 bytes. Year 0..9999 uses
four digits. Extended years use explicit sign and minimum width five,
matching 8/8 descriptor bytes at 0x459860.

static.log retains target instructions, raw builds and six disp32 fields.
Each build matches 501/527 raw and 501/503 outside those fields.
The two residual bytes at +39 and +44 implement unsigned >732 versus
target >=733. No branch normalization. Panic source location at 0x6405468
is unresolved. The i32 formatter, fmt::write and panic slots resolve to
0x1688c00, 0x1680500 and 0x1680cbf. Callee bodies and writer vtables
remain outside this comparison. Code and data bit flips fail comparison.

Each build checks 5864 displays against the binary table and catches
2328 panics across all ten-bit indices and eight years. Swapping paired
corrections breaks 4896 rows. This includes deliberately inconsistent
dates. No validity or chain reachability inference. 19 tests per profile
include framed leap-second output and failed clock formatting with
timestamp advancement. Tests use a separate binary to keep parallel
test output out of the existing ledger-json probe. No runtime target,
whole ELF or unwind equivalence claim. No registration or gate requested.
node115-thinlto-1628bc0 already covers the dependency. Next trace the
checked 100 ms adjustment in the grouped delivery branch.
