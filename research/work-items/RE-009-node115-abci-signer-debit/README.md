# RE-009 #3923 · Which account does the block worker debit after the staking update?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 552942ee56. Static ELF virtual addresses throughout. This connects
the [staking call](../RE-008-node115-staking-ring-input-provenance/README.md)
to the [round producer](../RE-009-node115-abci-round-return/README.md).

## Observations

The worker at 0x22ed900 receives a 64-byte result at 0x22eda47 from
0x3c3f780 via slot 0x64e4f40. It skips the first half for first word
0x8000000000000001. Otherwise that half feeds a two-representation
iterator. The ring arm walks 40-byte rows with key at +0 and value at
+24. The other arm calls 0x23856c0. That tree step returns key at
node +184 +20i and value at node +16i, for index i.

* Both arms converge at 0x22edc38. A null key ends the loop. A zero
  first value word bypasses the lookup at 0x22edc56.
* The worker copies the 20-byte key to rsp+400 and passes it with
  state +0xd88 through 0x64e4f48 to the [current signer lookup](../RE-008-i3928-staking-profile-signer-115/README.md).
  Tag 149 takes 0x22edbd3 to 0x2308120. Entry 88 in the signed-offset
  table at 0x5e9d98 goes to 0x2308274, a stack adjustment and return.
* Tag 418 selects the **returned** 20 bytes at rsp+178. They came from
  profile value +60. The worker copies them to rsp+80, sets edx to 1
  and calls 0x2a8aa70 at 0x22edc95. It retests the tag and continues.
  The LSDA at 0x20c0e4 routes an unwind from the debit to 0x22ee0ba,
  which also checks the tag before map cleanup. Unwinds from the tree
  step, signer query and miss cleanup go directly to 0x22ee0e1.
* The debit reads the map length at state +0x978. Empty and absent
  keys return without writing. A singleton compares 16 and 4 bytes.
  The general case hashes and searches, then bounds-checks the index.
  At 0x2a8ab33 the stride is 96. The load and store use bucket +16
  (row +8). SUB and CMOVAE retain zero on borrow. The independent
  [reference price caller](../RE-010-node115-reference-prices/README.md)
  at 0x2bf26ef also uses this helper.

The observed update is therefore a saturating subtraction of **one**
for a nonzero input word, a successful signer lookup and a present row.
The signer may differ from the input address. The economic meaning of
the word at row +8 is unresolved. The cap count in the existing row
model is at +32. No claim about rewards, balances or a fee amount.

## Implementation and comparison

[debit.rs](debit.rs) extends the MIT [open-order row probe](../RE-004-node115-open-order-row/README.md)
in a temporary directory using its unchanged Cargo manifest, lock and
row declaration. Two independent release builds agree. Of 116 equal-size
FDEs only [0x2a8aa70, 0x2a8ab6c) qualifies. One selected complete
STT_FUNC, zero raw-equal, one relocation-qualified, zero unmatched.
Register under fees with the sibling row read at 0x2a8a770. No duplicate
credit for ABCI, the row read, tree step or query.

238/252 bytes agree raw and 236/236 outside four actual four-byte
object fields. PLT32 at +129 and +174 targets 0x2b6e540 and 0x26fe6d0.
The same build reproduces the compact reader with the same symbols.
PC32 at +239 targets 0x644ac20, matching indexmap/src/map.rs line 820
column 30 after removing the crate version from the path. GOTPCREL at
+248 targets 0x64df620 resolving to 0x1680cbf. All 252 bytes agree
after placement. The CIE and CFI agree with FDE 0xd7b43c after binding
the CIE pointer and start PC. Neither side has a debit LSDA.

The adjacent-word build fails at +207 and +221. All 252 single-byte
low-bit changes, including destinations, fail. The verifier checks 70
instruction anchors with mutations and four exception routes. See
[compiled.json](compiled.json) for bytes, inputs, slots and negative
results. This build emits hash and find at 388 and 298 bytes versus 363
and 316 in the target. Those helper bodies, whole worker, other drop
arms, panic implementation and whole-ELF identity remain outside the
claim. No gate change. Next recover the caller's tree search at 0x22ed95a.

## Reproduce

Repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
GNU ar, rustc 1.95.0 and cached locked dependencies. Cargo uses two
codegen units, checked overflow and opt-level 3. The [offline log](offline.log)
records the builds. The first run added --write. No captured or rebuilt
binary runs.

```sh
D=research/work-items/RE-009-node115-abci-signer-debit
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/verify.py" --target artifacts/node/115/hl-node > work/replay25.log
cmp "$D/offline.log" work/replay25.log
python3 -B -m unittest tests.test_open_order_row_115
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```
