# RE-009 #3910 · Archive transaction hash timing and three dependency placements

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `49bd592fdcd0d9d4d4c80d981ad292c909b182c2`.
All observations of the node are static. Only locally authored tests ran.

The archive conversion computes the transaction hash and returns a populated
hash cell on its normal path for all five variants. The previous Rust code
waited until the first read. [The regression test](cache.patch) distinguishes
these paths without changing the signed data.

Three already registered helper bodies match **470/470 bytes** after 15
independent field assignments, a gain of 57 raw bytes. Five fields in the
transaction conversion stay open. [Prior rows](prior.json) retain the labels,
owners and original measurements. No Storage byte credit or milestone changes.

| Address | Existing owner | Raw before | Fields placed here | Raw after |
| --- | --- | ---: | ---: | ---: |
| `0x4355260..0x435540e` BlockBody drop | foundation / rust-core | 380/430 | 13 | 430/430 |
| `0x37be6f0..0x37be704` diagnostic | abci / rust-alloc | 16/20 | 1 | 20/20 |
| `0x59dbfb0..0x59dbfc4` diagnostic | abci / rust-alloc | 17/20 | 1 | 20/20 |
| `0x176d6c0..0x176ec94` wire conversion | evm | 5,568/5,588 | 0 | 5,568/5,588 |

## When the archive hash becomes available

The [block conversion](../RE-009-i3910-wire38/README.md) reaches the collector
at `0x176ef00`. The [prior compiler experiment](../RE-009-i3910-dep-archive-callee/README.md)
places 67 of 72 fields in the five-arm conversion using the collector, the
inverse conversion, callback templates and independent references. We rerun
that prediction on the censored view. Its typed initializer labels are
inferences from the compiler records, independently checked through the
signature offsets and paired vtable slots.

[alias.py](alias.py) traces both state words, each hash callback and the
return stores in the compiler prediction. Its instructions outside the five
pending call operands match the node after unsealing. The two state stores
in each row write 3 to a new stack cell. A reload, test and JNE enter each
respective initializer. Offsets in the last column are relative to the
returned envelope.

| Tag | First state store | Hash initializer call → destination | Callback at vtable +32 | Second state store | Setter call | Hash / state offsets |
| --- | --- | --- | --- | --- | --- | --- |
| Legacy | `176d849` | `176e80c → 176d128` | `176cec0` | `176d977` | `176ea23` | `e8 / 108` |
| 2930 | `176e4de` | `176e8a9 → 176d203` | `176cf60` | `176e60c` | `176ea3a` | `f8 / 118` |
| 1559 | `176df04` | `176e6d2 → 176d171` | `176d000` | `176e032` | `176e9f5` | `108 / 128` |
| 4844 | `176e215` | `176e76f → 176d1ba` | `176cf10` | `176e325` | `176ea0c` | `128 / 148` |
| 7702 | `176dc29` | `176e946 → 176d0df` | `176cfb0` | `176dd57` | `176ea51` | `118 / 138` |

All addresses and offsets in this table are hexadecimal. The callback receives
the signed payload, forms the signature pointer at offsets 144, 160, 176,
208 or 192 bytes, and writes both 16-byte halves of the result. The second
initializer receives this result via the stack. Its five possible vtables have
identical methods `0x176d380` and `0x176ce80`. The selected method at +32
consumes the captured pointer and copies those two halves to the fresh cell.
The wrapper passes the state address and force argument 1 to `0x5c87d50`.
On the fresh, uncontended normal path its compare-exchange acquires state 3
as 1, the callback returns normally and exchange publishes 0. The conversion
copies both halves and this state into the result following the 16-byte tag
area, payload and 72-byte signature. [Predictions](predictions.json) record
all five call sequences, return store addresses and checks. All ten individual
mutations from initially empty to complete are rejected. This inference assumes
ordinary ownership of the fresh stack slots and successful calls. It excludes
poisoning, contention, unwind behavior and validation of the hash algorithms.

## Rust change and controls

`src/node115-db/archive-block/checked.rs` aliases `SignedTransaction` to
`EthereumTxEnvelope<TxEip4844>`. The old match ended with
`EthereumTypedTransaction::into_envelope`. In the vendored alloy-consensus
2.1.1, `src/transaction/typed.rs` line 117 constructs a lazy signed envelope
directly for 4844 and calls `into_signed` for the other four variants.
`src/transaction/mod.rs` lines 293–297 use `Signed::new_unhashed`.

The proposed match pairs each concrete payload with the supplied signature
using `Signed::new_unhashed(tx, value.signature).into()`. Here the return type
selects `From<Signed<T>> for EthereumTxEnvelope<Eip4844>` in
`src/transaction/envelope.rs` lines 510–540. It calls `v.into_parts()` before
wrapping the concrete payload in the typed enum. In `src/signed.rs` lines
130–146 that operation calls `*self.hash()`, which uses `get_or_init` with
the transaction and signature. All five branches call `Signed::new_unchecked`,
which initializes a new cell with exactly that supplied hash at lines 36–41.
No wire hash is trusted or expected. This matches the two initialization stages
seen above. There is no change to signature verification or the admission rules.

The regression uses the existing synthetic MessagePack fixtures.
`Signed::map` at `src/signed.rs` lines 102–105 moves the original cell intact.
A test-only wrapper delegates to the real transaction and increments a counter
on fallback. Two reads have to agree with the hash of EIP-2718 bytes from a
separately converted copy. A deliberately uncached legacy transaction computes
once. The [old code](negative.log) reports one fallback per tag. The
[proposed code](positive.log) reports zero for each, and all 36 default tests
pass. The experiment demonstrates a timing difference. It establishes no
different transaction identifier or admission result.

## Five alias destinations stay open

The withheld caller has five identical setter candidates in its ten-element
initializer run. Each setter has its own vtable and no other identified
outside caller. Matching copies elsewhere lead to a disjoint conversion
at `0x3ef3d40`. Its five independently decoded branches store the corresponding
output tags, each using one setter. We tested whether sorting these *other*
five by function or by vtable address predicts the hidden pairing, and did
the same using the Rust probe. All four rules were fixed before comparison.

| Rule | Tag order | Correct fields | Wrong bytes |
| --- | --- | ---: | ---: |
| Other conversion, function | 1 0 4 2 3 | 2/5 | 5 |
| Compiler probe, function | 1 4 0 2 3 | 3/5 | 3 |
| Other conversion, vtable | 4 1 0 3 2 | 0/5 | 9 |
| Compiler probe, vtable | 3 1 4 2 0 | 1/5 | 8 |

[comparison.json](comparison.json) records the actual mapping only after
prediction. All 120 bijections yield distinct complete bodies. They agree
on the successful cache path above, including the exact same callback pair.
Choosing among them using the caller or its digest would provide no independent
placement. We retain the earlier 20 differing bytes and the earlier negative
builds. The previous 301 bytes of dispatch and unwind data replay unchanged.

## Placing the drop and diagnostics

[hold.py](hold.py) withholds all four complete bodies, four index records,
four physical FDEs, the dispatch table and both exception table gaps.
It locates index holes by alignment after the previous FDE and frame gaps
between physical neighbors. The wire LSDA censor begins at `0x19e608`
and covers the entire 292-byte gap. The prior model predicts 189 bytes
at `0x19e66c` by counting back its aligned size from the next LSDA.
The earlier compiler metadata and all three proposed links must predict
identically under 0xcc and 0x90 fill before any comparison. Inputs with
the original destinations are checked after predictions are fixed.
[extract.py](extract.py) projects only compiler bytes, field metadata and
frame inputs from historical records. It does not import target bindings.

[bindings.py](bindings.py) matches entire indexed FDEs outside compiler fields
and checks each disassembled operand position. The archive drop uses the
[430-byte object](../RE-009-node115-archive-value-ownership-units/README.md).
Its `0x4356460` owner is one of four matching context drops. All four call the
same ring destructor `0x458eff0`, with four element references agreeing on
`0x3d85960`. All three visible peer block drops call the same element on
normal and exceptional paths. This predicts the fourth copy's two calls.
The nearest 748-byte element drop `0x4354cc0` is wrong. The original stand-in
harness compiled a different 1,056-byte element drop. This remains an
independent negative result for the transitive callee.

For the header vector, exactly one of 27 matching 208-byte bodies has no
incoming use after withholding. The scan checks every unaligned four-byte
word in .text as a potential displacement from the end of that word plus
all RELATIVE addends. Every competing body also has a decoded direct edge
or a dynamic pointer. All 20 matching 429- or 446-byte peer drops select
the next such header body in address order. This independently agrees on
`0x43578e0`. This attribution assumes common element ownership, ordinary
linker retention and local grouping. Unseen computed uses are possible.
Other runtime bindings agree across the drop families and include the
unwind PLT. No claim of a unique source type or whole-link equality follows.

The [ABCI diagnostics](../RE-009-node115-abci-evm-filter-identity/README.md)
at `0x5a07ec0` and `0x5a08720` reference both wrappers by LEA at +0x233 and
+0x2b5 and store the pointers at the same stack argument offset.
A fresh post-ThinLTO object supplies the `Formatter::pad` symbol and its
1,065-byte template. One complete FDE matches at `0x167fa70`, with a
unique GOT slot at `0x64df720`. All 61 visible 20-byte wrappers agree.
The addresses identify diagnostic formatting helpers. No filter predicate
or Storage ownership is inferred from these wrappers.

The comparison uses zero masks. The drop also reproduces its 104-byte FDE,
48-byte LSDA with six call sites and 8-byte search entry. The historical CFI
projection omitted terminal zeros, so the physical frame gap determines the
one required zero. Each diagnostic reproduces a 20-byte FDE and 8-byte entry.
The shared CIEs are checked separately. Controls reject 29 alternative drop
bindings, two wrong formatter slots, all 15 independently displaced fields,
shifted starts, changed lengths and one-bit changes at each byte of each
candidate and its checked metadata. The 31 alternative bindings still pass
ordinary relocation masking.

## Offline reproduction

Run at the repository root with the authenticated artifact. The measured
Python environment used Python 3.12.14, Capstone 5.0.7, pyelftools 0.33 and
NumPy 2.4.4. [replay.log](replay.log) records the static check.
`INPUTS.sha256` pins the consulted historical records and source inputs.
`shards.sha256` records whole-file hashes at the base revision only.
[prior.json](prior.json) preserves exact individual rows for review across
unrelated edits to the same shards.

```sh
p=$PWD/research/work-items/RE-009-i3910-wire40
(cd "$p" && sha256sum --check MANIFEST.sha256)
python3 -B "$p/replay.py"
```

The optional `--proposals /path/to/private.json` emits the three candidate
rows with complete prior candidates, source SHA-256 and evidence digests. It
does not edit the registry.

To reconstruct the new ELF object projection, run on Linux x86-64 with
rustc 1.95.0 and LLVM 22.1.2. [build.log](build.log) records the compiler.
The measured build used one low priority CPU on an existing Boat container.
Only the necessary post-LTO objects were transferred for static extraction.
The complete archive harness rebuilds remain in the two linked peer packets.

```sh
bash "$p/build.sh" "$(mktemp -d)"
```

For the exact historical Rust regression, set `p` to this packet's absolute
path and invoke the following command from the pinned base revision. Provide
a populated offline Cargo cache, GNU coreutils, patch and rustfmt. The script
checks 30 before and after pins and applies [cache.patch](cache.patch) only
in a fresh scratch tree. No feature flags are enabled. Native RocksDB,
archive-index and async-reader paths are outside this run.

```sh
bash "$p/cache.sh"
```

[inputs.log](inputs.log) records the tested files. [negative.log](negative.log)
and [positive.log](positive.log) retain the test runner output excluding Cargo
dependency diagnostics. [cache-replay.log](cache-replay.log) records the two
counter vectors and suite summaries from a second, clean, offline replay.
A first repeat reused a private target directory across two builds
and was stopped when both sets of dependency artifacts accumulated. We
cleared that private cache and repeated from scratch. No captured program
was executed. All node and Rust checks were offline and used no user data.
