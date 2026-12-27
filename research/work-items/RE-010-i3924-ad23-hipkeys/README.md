# RE-010 #3924 · HIP-3 deploy admission keys

Component `action-dispatch`. Sole target Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `7f21f18d2f99514a8d8d5c84635931ecb883bada`. All addresses
are linked ELF virtual addresses with exclusive ends. New Rust and
verification code are MIT.

The [previous comparison](../RE-010-node115-hip3-key-pair/README.md)
covered the pair collector and a 91-byte excerpt of each caller. How do
the three complete callers select keys and propagate errors across the
18 raw variants? [hip.rs](hip.rs) now reproduces each full selector,
including the error branches and the cleanup blocks.

## Comparison

| Copy | FDE and compiler symbol length | Raw equal | Equal outside RELA | Table | Direct call sites |
|---|---|---:|---:|---|---|
| Central | `0x2947ff0..0x29486f9` | 1,663/1,801 | 1,657/1,657 | `0x5fe5ac` | `0x2bdb686`, `0x2c1c92f` |
| Recording | `0x52564e0..0x5256bcf` | 1,638/1,775 | 1,631/1,631 | `0x91e328` | `0x4e0fdee`, `0x550b9b5` |
| Timed | `0x5256bd0..0x52572bf` | 1,639/1,775 | 1,631/1,631 | `0x91e370` | `0x4e1015e`, `0x551e275` |

The [scope census](../RE-010-node115-action-dispatch-scope/scope.tsv)
provides the copy labels. Each caller instruction and enclosing FDE is
checked against #115. Of three complete bodies, zero agree raw, three
agree with compiler relocation fields accounted for, and zero remain
unmatched. The totals are 4,940/5,351 raw bytes and 4,919/4,919 bytes
outside the 108 fields. [bodies.bin](bodies.bin) stores the unplaced
Rust symbols in the order above. [records.json](records.json) retains
target bytes, raw difference offsets, Rust RELA records, address
bindings, both frame records and source digests.

Each symbol contains ten PC32, fifteen PLT32 and eleven GOTPCREL
fields. Each field covers four bytes, with addend −4. The verifier
checks actual instruction operand boundaries and symbol roles, resolves
each displacement to the stated address, and requires 5,351/5,351
placed bytes. A symbol has a single destination per build. External
address assignments are constraints observed in #115. Call targets and
the original link layout are not predicted by the build. The direct
callees have FDEs except for the checked `_Unwind_Resume` PLT stub.
Every indirect call uses a verified RELATIVE slot. The CIE with resolved
personality, CFA bytes including padding, and 73-byte LSDA with 11 call
sites agree in each copy. Frame addresses are resolved by the repository
[unwind comparator](../../../tools/unwind_compare_115.py).

The [three rebuilt tables](tables.bin) cover 54 cells and 216 bytes.
All 18 PC32 addends per table refer to the measured Rust symbol. Each
cell is placed as `selector VA + addend - (table VA + 4 * index)` and
must land on a decoded instruction. The complete results agree with the
three .rodata spans. [data-shard.json](data-shard.json) describes only
these spans. The unwrap message, 32-byte error vtable and 24-byte
Location also agree as file data. The three pointer roles are checked
against #115 RELATIVE entries. The
[lookup source](l1/src/dex_registry/clearinghouses.rs) deliberately places
`unwrap` at the observed line 11, column 29. This reproduces the
diagnostic coordinates without claiming original source recovery.

## Observations

RDI points to the result, RSI to the internal action and RDX to state.
The row vector begins at state +0x7c0 for central and timed and +0x1330
for recording. The length is two words into the vector. The body
compares the 16-bit result tag with 0x1a2 and propagates a 112-byte
error on the failing paths. A selected row has stride 0x510. A first
word at row +0x378 equal to the signed minimum yields false. Otherwise
the bit is true exactly when row +0x408 differs from that minimum plus
one.

| Internal tags | Selector behavior |
|---|---|
| 0, 1 | Check the name at +0x78. If name lookup fails, test the word at +8. The signed minimum propagates the error. Otherwise use the byte at +0x3d and drop the failed lookup. |
| 2, 4, 5, 11, 14, 17 | Check names at +0x48, +8, +0x18, +8, +8 and +0x78 respectively. Look up the row, read its index at +0x50 and select the indexed row's bit. |
| 3, 15 | Pass the coin at +8 or +0x20 to the parser, then divide the returned unsigned word by 10,000 to select the row. |
| 6, 7, 8–10, 12, 13 | Call five map specializations. Use the row pointer at result +0x20. A nonzero vector capacity frees the allocation using capacity × 8. |
| 16 | Pass +8 and the row vector to `0x434fae0`. On success submit its key and an explicit bit from +0x6d to the two-key collector. On error propagate the complete result without constructing a set. |

Names longer than 100 bytes give 0x158 with the header address.
A bounds failure in an indexed lookup reaches `unwrap_failed` with
0x156. Even success drops this eagerly constructed error. The other
named lookup errors flow through a different destructor copy.
The central singleton insert uses the vacant-entry path at
`0x26d5bb0`. The other two call `0x51d26b0`. The pair collectors are
`0x22bbd20` and `0x5348180`. At the pair helper, a successful lookup
writes tag 6 and its row bit. Consequently the two input keys may
coincide. The fixtures distinguish equal inputs from opposite bits.

## Inferences and limits

The names of the enum variants are local labels for the jump table.
The input structs project only reads made by these functions. The
key type follows [the action checks](../../../src/action-dispatch/src/checks.rs).
The two error types in the probe give separate destructor symbols for
the measured calls. Their payload carriers model the ABI. The map and
parser wrappers retain direct-call boundaries. Their service bodies,
error vtable methods and allocator implementation are outside this
three-body comparison. The previous
[map evidence](../RE-010-i3924-action-dispatch-map-single-dex-wave5/README.md)
and [coin parser evidence](../RE-010-i3924-action-dispatch-perp-coin-parsers-wave4/README.md)
cover related callees separately.

[fixtures.rs](fixtures.rs) links synthetic boundaries to the independent
Rust selector. [vectors.py](vectors.py) interprets the #115 selector and
the shared pair helper using the repository's offline Python instruction
model. It supplies matching lookup, parser and map results and checks
the allocation, error drop, panic and set arguments. For the set calls
the model records input keys and models uniqueness. No captured program
runs. [vectors.tsv](vectors.tsv) records all 246 cases per copy, 738/738
matching Rust replies and helper choices. The inputs vary lengths
0/100/101, row and coin boundaries including the maximum unsigned word,
fallback state, both bits, two synthetic error forms including a 96-byte
payload, and empty and allocated map results. The model visited 356
central selector instructions and 352 in each other copy. Unwind cleanup
is checked statically. Native exception behavior remains untested.

## Reproduce

Run from the repository root with Linux x86-64, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33, rustc 1.95.0, LLVM 22.1.2 and the
[vendored allocator harness](../RE-010-node115-dispatch-low-vault-scope/Cargo.lock).
The first harness used cached indexmap packages. The [independent Linux
replay](allocator-replay.log) at 2c1232ba36cc92baa7d493dcf11d302d2f96fb4e
found an empty registry cache, then used the existing offline path dependencies
for tikv-jemallocator 0.6.0. All three raw bodies, tables and differential
vectors have identical hashes to the original run. The new record pins this
harness and the verifier used to run it.

```sh
p=research/work-items/RE-010-i3924-ad23-hipkeys
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --static
python3 -B -m unittest tests.test_action_dispatch_token_selectors_115 tests.test_action_dispatch_selection_collectors_115 tests.test_action_dispatch_asset_key_try_fold_115 tests.test_unwind_comparison_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) builds the locked allocator offline and compiles
the Rust probes twice in fresh directories under `work/hipkeys`. It
uses edition 2021, optimization level 3, overflow checks, ThinLTO,
v0 symbol mangling, and 6/16/8 codegen units. Central also uses inline
threshold 175. Exact compiler commands appear in the records, where
`$DEPS` is `work/hipkeys/target/release/deps`. These settings reproduce
the measured outputs. The original flags remain unknown. The static
mode checks retained evidence without compiling or running fixtures.
Use `--write` to regenerate packet data and `--emit-shard` to emit the
code registration shard.

## Evidence

Change types: non-ui

Test results: Two builds per copy agreed on symbols, fields, unwinding
and tables. The 738 differential cases and 28 related unit tests passed.
All 6,252 mutation checks rejected damaged data, covering a bit flip
at each placed code, table, CFA and LSDA byte, ±1 lengths, altered
relocation type or addend, swapped symbol roles and redirected cells.

Proof of change: Before this packet the three caller windows remained
open. Forcing early inlining of `helpers::idx` reproduces a nine-byte
extent mismatch in all three copies (1,810/1,784/1,784 bytes). Its
unplaced bodies, fields and unwind records are retained under
`early_inline`. Moving name-to-index resolution into a separately
compiled module leaves the compiler free to inline later and recovers
the original error-return sequence.

Runtime logs: [Offline Linux log](offline.log), [comparisons](records.json)
and [synthetic results](vectors.tsv). This packet requests no component
gate. It establishes three measured functions and three tables. Full
dispatch, called implementations and linked ELF identity remain open.
Next verify the fallback's optional metadata layout in the producing
decoder and its handoff to the deploy handler.

## Replaying from a different checkout

The [second Linux run](checkout-replay.log) retains the failure when
rechecking the original record on 9a2a6afe921c4a56ff61f620fda1fd5f4cac156f.
The comparison library changed and Cargo gave the vendored allocator a
different filename. The recorded arguments now use `$ALLOC` for the unique
`libtikv_jemallocator-*.rlib` found in `$DEPS`. The compiler receives the
actual filename. New and original `bodies.bin`, `tables.bin`, `vectors.tsv`
and table shard compared byte for byte. The new records pin the updated
comparison library. A further full rebuild reproduced those records.

[Two further Linux builds](replay-3ec.log) on
`3ec973d625a1aced38545d4d46000651ed099323` updated the pinned registry
reader and recorded pyelftools 0.32. The stale-record failure and full
record diff are retained. The two code and table blobs, the data shard
and all 738 cases stayed byte-identical. The second build reproduced the
updated record without writing to the packet.

## Integrated replay

Linux rebuild on
`3ec973d625a1aced38545d4d46000651ed099323`.
The final run used pyelftools 0.33. The prior 0.32 run remains in
`replay-3ec.log`. Only the recorded version changed in the JSON comparison.
