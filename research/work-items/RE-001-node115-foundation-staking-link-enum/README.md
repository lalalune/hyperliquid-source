# RE-001 #3906 · StakingLink MessagePack decoder

Foundation / vendored-crates. Static Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c4898211e5 and [the order enum comparison](../RE-001-node115-foundation-json-trigger-enum).
Can one compiled decoder explain the bare and map paths from
[the User map](../RE-001-node115-foundation-rmp-hint-staking)?

## Evidence

The map at ELF VA 0x3738310 passes StakingLink and the three names at
0x6491e68 to the call at 0x373848a. The complete FDE [0x2f3c870,0x2f3ca9b)
tests for one entry at +0x11d, +0x138 and +0x178. Its call at +0x18e
reads the map tag via 0x32624a0. The bare variant route at +0xc3 calls
0x4683bb0, which reaches the same tag parser at +0x17. Both compiled
calls name one local function. The 193-byte bare visitor qualifies and
references the field tables at 0x64919a8 and 0x64919b8, corroborating
[the bare visitor](../RE-001-node115-staking-link-unit).

| Index | Name | Map destination | Payload field |
|---:|---|---|---|
| 0 | Requested | 0x31311b0 | staking_user |
| 1 | TradingUser | 0x30a8750 | staking_user |
| 2 | StakingUser | 0x338e710 | trading_user |

The field references and one-element diagnostics agree in all three
pairs despite different extents. Reversing the first two variants
would preserve field text but change the diagnostic binding. Replay
checks both and follows the name pointers and lengths in object and ELF.

## Implementation and controls

The MIT probe uses the User and L1Map types from the locked state
harness, the earlier StakingLink definition and keep.rs from
[the rmp-serde investigation](../RE-002-node115-part-vendored-crates-14-rmp-enum-readers).
An I/O error retained through a trait object keeps the drop argument
by pointer. Calls at +0xd6 and +0x218 both resolve to 0x3025e80,
which qualifies at 189/209 raw. Removing that use shrinks the destructor
to 206 bytes and the reader from 555 to 546. A separate IgnoredAny
sequence consumer retains the mode argument on nested reads. These
consumers model compilation context. The original source is unknown.

Two builds agree across 16 local post-ThinLTO objects. One full STT_FUNC,
517/555 raw, 511/511 outside 11 four-byte PC32, PLT32 and GOTPCREL fields
with addend -4. Zero raw-identical functions. Both EOF descriptors,
the panic slot and unwind import are checked. Every low-bit displacement
change passes masking and fails binding. Opcode corruption and a one-byte
shift fail comparison. CIE and FDE comparison excludes personality, CIE
reference, initial PC and LSDA pointer with separate personality slot and
LSDA checks. See bodies.bin, census.json for unlinked bytes, masks, raw
differences, destinations and hashes, and offline.log for the replay.

## Reproduce

Repository root, fresh paths, Linux x86-64, rustc 1.95.0, Python 3.12,
pyelftools 0.33, Capstone 5 and GNU c++filt. Locked offline archives,
ThinLTO, 16 units, opt-level 3, overflow checks, v0 symbols. No target or
probe execution.

```bash
base=research/work-items/RE-001-node115-foundation-json-evm-user-rows
p=research/work-items/RE-001-node115-foundation-staking-link-enum
for i in a b; do
  bash "$base/build.sh" work/deps75$i
  bash "$p/message.sh" work/morelinked75$i work/deps75$i
done
bash "$p/message.sh" work/morelinked75c work/deps75a control
python3 -B "$p/rebuild.py" work/morelinked75{a,b,c} >work/link75.log
cmp "$p/offline.log" work/link75.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

Capture uses rebuild.py --write, census.py --register and make catalogue.

## Remaining gaps

The caller misses at 853/854 bytes. The selector is 1768/1769 and
all three payload readers are 6569/6571. The selector contains one
five-byte call to any_num where #115 uses six-byte GOT indirection.
Each payload has two such calls. The corresponding helper lengths
also differ (885/944, 587/699 and 550/626). No substitution or
credit for these helpers. Next isolate any_num at 0x33df510 in a
separate crate. Full data, vtables, helper graph, unwind placement
and component identity stay open. No gate change.
