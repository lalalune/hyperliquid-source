# RE-007 #3916 · Which token row layout reproduces the SpotMeta destructor?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Risk, base c4898211e5 plus [spot result](../RE-007-risk-spot-result/).
The [type owners](../RE-001-node115-function-owners/type-owners.tsv) assign
SpotMeta to assets via l1/src/spot_meta.rs. The risk caller motivates
this comparison. Register one rust-core dependency in fp-assets.json.
No first-party, parent, twin or helper
credit. No gate change.

## Observations

ELF VA 0x30266a0..0x3026e6a, exclusive end. FDE 0x11cd768, LSDA
0x299d90. All 1,994 target bytes agree with the placed object.
1,823 agree raw and all 1,798 outside 49 four-byte RELAs agree.
The CIE, CFA, personality, LSDA, types, filters and 20 call-site
rows agree. [offline.log](offline.log) retains text pairs, raw
control builds, frame records, helper results and call bytes.
[records.json](records.json) records both hashes, raw mismatch
offsets, symbol names, addends and resolved destinations.
[bodies.bin](bodies.bin) is the unplaced STT_FUNC.

[SpotClearinghouse dispatch](../RE-007-risk-spot-clearinghouse-dispatch/)
binds the same destructor symbol to E8 calls at 0x31b5e3e,
0x31b7719, 0x31b7be3, 0x31b8be2, 0x31b92b5, 0x31b94fe, 0x31b9825
in 0x31b5450 and at 0x30306d5 in 0x30306c0. The verifier checks
both whole caller hashes and all eight displacements against the ELF.

The token loop uses the pointer at +32 and length at +40. It
advances by 344 and calls 0x3d8e1f0 at 0x30266f0. Both normal and
cleanup loops and both capacity calculations use this stride. The
last call to that helper is at 0x3026da0. The object uses the same
symbol in both places.

## Reconstruction and controls

The [assets reader](../RE-004-i3908-assets-json-struct-readers-wave2c/)
identifies frozen_users as an optional set. The
[annotation setter](../RE-004-token-annotation-115/) independently
uses 344-byte rows. [run.sh](run.sh) changes the field type in the
throwaway model from BTreeSet of User to Option of that set. The
plain model produces the same length with 336 instead of 344 in
exactly four immediates at +0x49, +0x66, +0x6f9 and +0x716.
The text comparison tests every difference. This supports the
reader's layout. The destructor alone cannot identify which field
causes a change in element size.

[entry.rs](entry.rs) retains the metadata and token destructors,
the token-name deque and consuming map iterators. ThinLTO import
limit 75 yields 1,818 bytes with 49 fields. At 87 the output
qualifies in two separate builds. Controls and positives use the
same allocator, opt-level 3, overflow checks, 16 codegen units
and a no-op final linker. No generated text is inserted into code.
No probe or capture runs.

The [EMA routines](../RE-007-risk-oracle-ema/) check symbol reuse
and apply S + A - P with A = -4 at the observed destinations. Each
redirect, both one-byte shifts and 1,994 individual bit flips fail
exact comparison. Only 196 in-field flips survive masking. The
hashbrown raw/mod.rs Locations at 0x647a820 and 0x647a910, path
bytes, three GOT slots and unwind stub agree.

Nine of 18 distinct direct child definitions qualify outside their
fields. Equal-length mismatches remain at 0x3908620, 0x392f8e0,
0x3904b80 and 0x39094e0. Length differences remain at 0x3d8e1f0,
0x390cf80, 0x3907b70, 0x302fa40 and 0x3931530. Next isolate
OutcomeTracker at 0x302fa40, currently 1,071 versus 1,243 bytes.
Transitive code and data, actual build context, runtime semantics
and full risk identity remain open.

## Reproduce

From the repository root on Linux x86-64, Python 3.12.3, pyelftools
0.33, Rust and Cargo 1.95.0 with LLVM 22.1.2 and cached locked
dependencies. The setup uses the adjacent spot result packet's
library preparation through the dispatcher entry boundary.
Initial export adds --write to run.sh and runs make catalogue after
registration. Only symbol IDs are indexed by first use for record
comparison across checkouts. The full pre-link bytes must repeat.

```sh
p=research/work-items/RE-007-risk-spot-meta-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" >work/risk-spot-meta-drop.log
cmp "$p/offline.log" work/risk-spot-meta-drop.log
python3 -B "$p/register.py"
make verify catalogue-check
```
