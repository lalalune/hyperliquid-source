# RE-010 #3924 claimRewards event label selection

Action-dispatch, Linux x86-64 #115 ELF virtual addresses. SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b7df6f8cd50ce262014d5c6e46b8bdc03660588e recovered quantity only.
This adds the adjacent owned label in src/node115-claim-rewards/label.rs.
The independent MIT book implementation from RE-007-node115-risk-book-lookups
is used by the offline probe only. No change to production dependencies.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, binutils 2.42 and
rustc 1.95.0. Only independent code runs. The replay uses two fresh Cargo
target directories under work, locked offline vendor sources, rustc -O
with overflow checks, and object extraction. See replay.py for all flags.

```sh
set -eo pipefail
p=research/work-items/RE-010-node115-claim-rewards-source
s=src/node115-claim-rewards
python3 -B $p/verify.py | diff $p/verification.json -
for d in account-credit event-quantity event-label; do
  python3 -B $p/$d/replay.py | diff $p/$d/static.log -
done
for mode in '' --release; do cargo test --offline --locked --manifest-path $s/Cargo.toml $mode; done
sha256sum -c $p/MANIFEST.sha256
```

## Evidence

static.log records the complete 331-byte FDE at [0x421b2e0,0x421b42b)
and selected caller and callee instructions. At 0x54e3511 the handler
passes key and context at r13+144 through slot 0x64e5050. It moves
24 result bytes to event +8 before the sink call (event-quantity).
The helper passes context+72 to slot 0x64e5a60 at 0x421b300. It resolves
to the registered book lookup 0x3c087b0, verified by full body hash.

The lookup returns tags 0 and 1 for first and second key matches, 2 for
absence, 3 for errors including missing row and neither key matching.
Only tags <=1 reach the multiply by ten. Overflow selects all ones,
then the add uses carry to saturate. The formatter uses the decimal pair
table via 0x1689420 and template 01 2b c0 00 at 0x430b45. The probe
resolves its own PC-relative format relocation to the same four bytes.
Both fallback tags test key zero first (immediate USDC), otherwise check
context+40, select the 344-byte row via context+32 and copy name bytes
using row+56/+64. Empty names bypass memcpy. Names, String and projection
types are inferred. The handler separately checks bounds before this call.

## Implementation and comparison

tests.log records 11 tests per profile. probe.rs connects event_label to
the existing side_of Rust implementation. For each of 3 keys and 12 IDs,
modes 0..5 select first, second, absent, inconsistent row, absent row and
both sides equal. The singleton branch model matched all 216 outputs in
both builds. Wrapping changed 18 outputs, resolving errors as first sides
changed 72. These are synthetic comparisons against static observations.
No captured execution or inference about reachable production IDs.

## Results and limitations

Both compiled .text.label sections are 280 bytes, versus 331 on target.
static.log retains full hex, hashes and relocations. No masks, padding,
truncation, aligned credit or gate requested. The object calls String
clone where the target has an inline copy path. Call resolution and
template equality do not establish formatter, allocator, panic, unwind,
multi-entry lookup, linked layout or whole-ELF identity. Next compare the
sink's event insertion and rejection branches at 0x51fb310.
