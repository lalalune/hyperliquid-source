# RE-001 #3906 · JSON stake and deployer rows at 0x375ad90 and 0x3738f60

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e10c6b58c6 and the companion RE-001-node115-foundation-rmp-row-cleanup
packet. Static comparison only. Does the JSON visitor use the same row
layout and cleanup split as the MessagePack visitors at 0x3763390 and 0x373f550?

## Evidence

The call at 0x3ca5452 inside 0x3ca5220 reaches the half-open .eh_frame
extent [0x375ad90, 0x375b04e). All addresses are ELF VAs. The key call
at 0x375ae72 reaches 0x3f4c9b0. Comparisons at +0x2b and +0x2f check
the decimal digit bounds 0x2f and 0x39. At +0x56 the reader checks a
closing quote. The value call at 0x375ae84 reaches 0x3f4b3a0. The latter
calls 0x40d3500 at +0x91. Both that function and 0x33a7340, called
at 0x37634ae in the MessagePack visitor, reference validator_to_stake,
hv and max_n_validators. offline.log records both field-reference sets.

The two visitors share growth at 0x43bc0c0 (80-byte rows), conversion
at 0x3cba0a0 and three cleanup functions. Row destruction at 0x3d833b0
reads +24, while the pending value drop at 0x36df980 reads +16. The
difference is consistent with the eight-byte key. The exceptional
vector path calls 0x36d0c20. The MessagePack key literal Round at
0x7d3b21 and these shared destinations support the Round to
CValidatorStakes inference. Numeric JSON key parsing alone cannot
identify this type.

The call at 0x3c705d2 inside 0x3c703a0 reaches the second complete
extent [0x3738f60, 0x373928a). The key call at 0x3739056 reaches
0x420da50, which calls 0x3fbc280 at 0x420db07. The JSON value seed at
0x3f491c0 calls 0x4102fb0. Its references to at, ndo, vnm, a and sd
agree with those of 0x32b1830, the MessagePack value reader. The latter
visitor loads OutcomeDeployer at 0x373f69e. Both visitors share growth
at 0x43bc210 (104 bytes), conversion at 0x3cb6f00, row cleanup at
0x3d86960, pending value cleanup at 0x36e0260 and vector cleanup at
0x36d3f50. The first two destructors load from +24 and +0 respectively.
These observations support a 20-byte address key and DeployerState
value. The concrete Rust address wrapper is an inference.

## Implementation and comparison

The visitor uses the MIT RE-008-alt-exchange-book-rmp models. src/main.rs
retains both deserialize_any and deserialize_struct callers and value
destructors. This reproduces an incoming first-entry flag in DL. Keeping
only deserialize_any in an exploratory build yielded a constant 1.
The control build removes the value-drop references from the two-caller
model. The stake body stays 702 bytes but matches only 448 raw bytes and
differs outside relocations starting at +0x3c. The deployer control
stays 810 bytes, with 536 raw matches and a first mismatch at +0x43.

The first deployer build wrapped Address in another derived newtype.
It produced 826 bytes. Changing only the visitor to Address yielded
810 bytes but only 702 raw matches. A direct growth call moved the
error branch. Using Address for the library append and collect
consumers as well reproduced the indirect call through 0x64e68a8.
The Address reader itself matches 208/224 raw and qualifies outside
relocations. This evidence does not distinguish every possible wrapper.

The two full post-ThinLTO STT_FUNCs match 637/702 and 745/810 raw,
630/630 and 738/738 outside 18 four-byte PC32, PLT32 or GOTPCREL
fields each, all with addend -4. Neither matches entirely raw.
bodies.bin holds the compiled functions. census.json includes the hashes,
difference offsets, symbols, resolved slots, helper checks and LSDA.
Two clean builds agree. Replay checks the duplicate-key string at
0x79dce8, direct call targets, GOT destinations and _Unwind_Resume PLT.
CFI excludes the CIE personality pointer, FDE CIE reference, initial
location and LSDA pointer, checked separately. The personality slot
0x64efa28 points to 0x5cad7b0. The LSDA bytes agree. Shifting the window
one byte or flipping an opcode fails comparison. Each field mutation and
a substitution of the valid value destructor into the row loop pass
masking but fail the binding check.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e,
LLVM 22.1.2), Python 3.12.3, pyelftools 0.33, Capstone 5.0.7 and
GNU c++filt 2.42. Use fresh output directories. build.sh uses offline
locked dependencies, release ThinLTO, 16 codegen units, overflow checks,
v0 symbols and five jobs. No captured or rebuilt executable runs.

```sh
p=research/work-items/RE-001-node115-foundation-json-stake-rows
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/merge18-1
bash "$p/build.sh" work/merge18-2
bash "$p/control.sh" work/merge18-control
python3 -B "$p/replay.py" work/merge18-1 work/merge18-2 --control work/merge18-control/target >work/check18-stake.log
cmp "$p/offline.log" work/check18-stake.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

## Remaining gaps

No helper or duplicate credit. The stake key parser is 175/184 bytes. Row
and value cleanup each compile to 213/314. The value seed, collection
helper, vector cleanup, initial key scan and custom error qualify outside
their own relocations. Transitive helper and data bindings, indirect
dispatch, vtables, original layout names and whole-program identity
remain open. The concrete UserUsd model also qualifies at 0x372f860,
already covered by the USD packet.
The deployer value seed and vector cleanup qualify. Its growth
helper is 94/100 bytes, row drop 137/223 and value drop 136/222.
The conversion only matches 325/523 raw and fails outside relocations.
Next compare its address ordering path and the original wrapper.
No gate requested.
