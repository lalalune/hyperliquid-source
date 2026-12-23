# RE-004 #3908 · First leverage byte by asset on node #115

Assets, Linux x86-64, base `572e03b117fd1e41787b7f2e5fb08e672868310d` plus
this packet and two MIT Rust units in `src/node115-perp-tier-selector`.
Static target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are linked ELF VAs, ends exclusive.

## Question and prior coverage

What does the caller of the tier selector at 0x3c42015 do when the first
tier is absent? The seed catalogue is empty. The base byte catalogue has
no window or extent mismatch overlapping 0x3c41fd0..0x3c42125. It records
381/420 raw bytes for [the resolver](../RE-007-node115-margin-resolver/)
and 283/283 for [its search](../RE-007-node115-margin-search/).
The existing no_std lib.rs selects a logical origin and three words.
input_only_driver.rs translates fixtures for that relation. The two Cargo
test files exercise selection, domain checks and wrap. None reads the
selected tier collection. The [first-tier reader](../RE-007-node115-first-tier/)
at 0x38b4e20 unwraps an empty result. That behavior would be wrong here.

## Observations

[Offline output](offline.log) contains the complete compiler hex, ELF
relocation, FDE/CIE coordinates, hashes, selected disassembly and controls.
FDE 0xe538e0 covers 341 bytes. Capstone decodes 85 starts, all reachable
by following both conditional edges, direct jumps and call fallthrough.
This is structural reachability only.

* 0x5392890 calls via RELATIVE slot 0x64e6b78 to this entry. Its consumer
  reads a word and the next byte and compares the word with 418.
* The entry computes the unsigned remainder by 10000, checks against
  [RSI+16], then indexes 32-byte rows via [RSI+8]. A miss stores the
  original 64-bit input at output +8 with tag 100. On a hit the dword
  at row +24 goes in EDX, with RSI unchanged and RDI pointing to the stack.
* 0x3c42015 calls through 0x64e6dc0, RELATIVE to 0x3c43150. That FDE
  compares EDX against 50, calls 0x4556c50 on its custom deque path,
  and writes the collection pointer at +16. The new caller reads it
  at 0x3c4201b. Only the high-bit-only first word overflows NEG.
* On overflow the reader descends via +456 by height, checking a count
  at +450. Null root or empty leaf keeps AL=3. Otherwise the first
  value starts at leaf +0. The deque path uses 3 on zero length, else
  subtracts capacity once if needed and takes base + 40 × index + 8.
  Both nonempty cases load one byte at value +24. The result goes to
  output +2 with tag 418. There is no clamp to 20 or mode check.

## Reconstruction and comparison

`tier_meta.rs` gives the six opaque prefix words of the resolver a typed
universe and three unknown words. It reuses the repository clearinghouse
margin_resolver and margin_tiers units, including the lazy array, custom
search, view and row types. `asset_tier.rs` implements the caller and
three tests. These are standalone std units built directly to preserve
the existing no_std package. No new Cargo dependencies. Asset ID, table,
leverage and result names are interpretations. The private reply models
only observed writes with MaybeUninit. Its final word allows an indirect
return and makes no claim about the full buffer size. The safe conversion
reads only the tag and active payload.

An exploratory tagged enum with an external call produced 347 bytes at
-O and 340 at opt-level 2. Writing the active payload before the common
tag in the connected build gives 341. **Registration candidate** for
assets, first-party Rust, 0x3c41fd0..0x3c42125, 337/341 raw, 337/337
outside the sole R_X86_64_GOTPCREL at +71, width 4, addend -4. Unlinked
zeros differ from a54d8a02. The verifier checks the undefined symbol
against the built library definition and the target displacement and
RELATIVE destination independently. No linking edits or other masks.
The local typed resolver is 433 bytes versus 420. No helper identity,
unwind-byte, initialization, global data, full ABI or whole-node claim.
Next compare the typed resolver's code generation against the existing
ThinLTO resolver proof. No registry or gate changes.

## Evidence

Change types: non-ui

Test results: Python 3.12.3, GNU nm 2.42, rustc 1.95.0 x86_64-unknown-linux-gnu.
The verifier uses edition 2021, -O, overflow checks on, an rlib, a caller
object and a Rust test executable. Only independent Rust is executed.
Five original tests and three new tests pass. The latter cover modulo
wrap, full-width misses, IDs 0/49/50/51, both empty forms, wrapped deque,
and a multilevel tree with first leverage 255. `make doctor` passed.
`make verify` failed both on 2c80538111 before the packet and on the final base with the same digest error for
`src/node115-agent-erase-state/nonce.rs`. An earlier checkout f7af0efa5b
failed on `../../../tools/node115_lu_bintableinit_caller_6sites.py` before
Boat refreshed main. Full suite and public PR checks stay with integration.

Proof of change: the previously uncovered caller matches outside one
validated operand. Changing the empty-deque immediate in a private input
copy from 3 to 2 fails byte comparison. Corrupting the excluded displacement
or substituting the search destination fails the separate binding check.

Runtime logs: [offline.log](offline.log). Reproduce from repository root.

```sh
make doctor >work/a05doctor 2>&1
make verify >work/a05verify 2>&1
s=src/node115-perp-tier-selector
p=research/work-items/RE-004-node115-part-assets-05-proof
cargo +1.95.0 test --manifest-path "$s/Cargo.toml" --offline --locked -j2 --target-dir work/a05/cargo
python3 "$p/verify.py" >work/a05-replay.log
cmp "$p/offline.log" work/a05-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
