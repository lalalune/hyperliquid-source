# RE-010 #3924 claimRewards delivery and recorder bindings

Action dispatch, Linux x86-64 #115 ELF VAs. SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 174ef950780efb61c9a7231ddad85922d464067e built a ClaimEvent only.
src/node115-claim-rewards/sink.rs now consumes the record through queue
insertion, discard or a writer request. Independent MIT projection.
Prior findings and compiled inputs belong to RE-004-i3908-p02b-event-writers
and RE-010-i3917-block-event-drain. This joins their existing results to
the claim call site. No duplicate registration or gate requested.

## Reproduce

Root, Linux x86-64, Python 3.12.3, Capstone 5.0.7, binutils 2.42,
rustc 1.95.0. Only independent code runs. tests.log redacts the root.

```sh
set -eo pipefail
p=research/work-items/RE-010-node115-claim-rewards-source
s=src/node115-claim-rewards
python3 -B $p/verify.py | diff $p/verification.json -
for x in account-credit event-quantity event-label event-record event-delivery; do
  python3 -B $p/$x/replay.py | diff $p/$x/static.log -
done
for mode in '' --release; do cargo test --offline --locked --manifest-path $s/Cargo.toml $mode; done
sha256sum -c $p/MANIFEST.sha256
```

## Evidence and implementation

static.log includes the caller excerpt and three full FDEs.
0x54e359d calls via 0x64ebc18 with state+0x7c0. At 0x51fb369 only
subtracting 2^63 from zero sets overflow. That case releases recipients
and payload without a clock call. Otherwise slot 0x64e0990 supplies
time even if later discarded. 0x51fb46e passes recorder +0x798 to
0x51ca4e0. At recorder+176, nonnegative words classify as 1, negative
words lose the sign bit. Class 0 writes with the first sample. Class 1
appends 248 bytes and increments length. On equality with capacity the
call through 0x64ebbd8 reaches 0x5962a80 (minimum 4, double, alignment 8).
Other classes skip when the first dword at sink+0xb58 is zero.
Otherwise the group uses a second sample, block number and time.
A set delay flag selects the 0.1 constant at 0x4593e0 and checked time
adjustment. Failure uses the 12 bytes at 0x4679d0.

The two existing compiled bodies have 362/394 and 656/740 raw equal bytes.
replay.py checks both hashes, ELF relative slots and memcpy import, and
places each recorded PC32, PLT32 or GOTPCREL field using destination plus
addend minus field VA. The fixed map uses prior operand observations and
target slot/data addresses. No mask or target instruction copying.
All 8+21 fields yield complete equality at these placements. Moving the
first slot by eight fails each comparison. This checks consistency with
the selected link map. It cannot independently establish unique symbol
identity, helper implementations, unwind behavior or linker layout.

## Results and limitations

Two fresh rustc -O builds with overflow checks agree with the branch
model on 980 cases each. Changing overflow to sign changes 420 outcomes,
testing a byte for time changes 96, and redirecting class word 2^63+1
changes 120. Synthetic classifier probes include unreachable capacities.
13 tests per profile include nine ordered inserts across three growths.
Use coherent native capacity and Vec capacity for actual buffer tests.
The Rust projection returns owned requests at the writer boundary.
It delegates clock and checked adjustment, assumes allocation succeeds
and makes no compiled identity claim for this new projection, runtime
claim or whole-ELF claim. Next follow claim variant 17 through the
immediate writer 0x4e3c5a0 and verify serialized fields.
