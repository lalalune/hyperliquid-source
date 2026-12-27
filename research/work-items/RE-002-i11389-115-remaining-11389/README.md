# RE-002 · #11389 · Compact JSON pair writer at 0x2588530

Foundation / vendored-crates, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3a2ab957b183a2955a8848616ff36a956d078d9c`. Static evidence only.
The new result is the ordered value encoding for both paths of this unregistered
writer. No aligned writer comparison, registry entry or gate credit is requested.

## Observations

All addresses are ELF VAs. The FDE at 0xd237d0 gives
[0x2588530, 0x2588c9a), file offset 0x2587530. The call at 0x2d56d62 in
`node115-alt-action-serialize-2d56ca0` passes a 72-byte iterator on the stack.
The catalogue label there uses a generic Named<T> representative. It does
not identify the value type. The registered neighbours at 0x2587d90 and
0x2588ca0 are separate sequence writers.

At 0x2588569 word zero equal to 2 selects two slices. The step at 0x25885fb
advances 32 bytes and 0x2588604 selects offset 24. The other path calls
0x23865f0 (registered BTreeMap iterator next). The first item loads a byte
at 0x25886a3, emits a bracket, quotes the key using pointer and length
at offsets 8 and 16, then emits a comma and opening quote. The value byte
indexes signed 32-bit offsets relative to 0x5ef5a8. Later items dispatch
relative to 0x5ef5c4. Following each branch to the escape call gives

| Tag | First block | Later block | Bytes sent to 0x25bf330 |
|---:|---|---|---|
| 0 | 0x2588749 | 0x258898f | dateTime |
| 1 | 0x25887df | 0x25889da | date |
| 2 | 0x25887c3 | 0x25889a8 | string |
| 3 | 0x25887d1 | 0x25889c1 | shortString |
| 4 | 0x25887b5 | 0x258881b | hlPerp |
| 5 | 0x25887ed | 0x25889f3 | uInt |
| 6 | 0x25887fb | 0x2588a0c | uDecimal |

The log retains both raw tables, literal locations and lengths, FDE, caller,
all direct calls and the Rust object comparison. The remaining call destination
0x231e050 is the registered RawVec reserve helper.

## Inference and limits

The evidence supports compact JSON arrays of string and unit-enum pairs.
Both tables agree in order and spelling with the existing KeywordHint in
`src/action-wire/src/user/nested/outcome.rs` and the String-to-KeywordHint
keywords field in
`src/node115-abci/src/state/named_checkpoint_typed/spot_clearing/outcomes.rs`.
This ties the previously generic writer to the outcome keyword vocabulary.
The checkpoint model uses a BTreeMap and cannot alone establish this iterator.
`probe.rs` uses a String and a seven-case Kind with a tree or deque iterator,
informed by the MIT iterator pattern in RE-002-i3929-json-collect-seq-p10.
The Rust names, source container, feature selection and original build flags
remain unknown. No behaviour is inferred for tags outside 0 through 6.
The probe has two collect_seq users and a Display user to keep shared
functions out of line. Reserving a second element width limits specialization.

The baseline without capacity emitted a 1,319-byte writer and 488-byte
escape helper. With capacity the writer grew to 1,506 bytes against 1,898,
and the helper matched 512/552 bytes raw and 512/512 outside relocations.
All seven Rust table entries agreed with both target paths. Rebuilding with
`hlPERP` in place of `hlPerp` left the entire writer body byte-identical
but failed the data comparison at tag 4 alone.

Earlier exploratory builds had missing private module documentation,
missing Chunk cfg and missing optimized MIR with metadata-only compilation.
The final build emits both metadata and objects. An initial single-user
wrapper was 1,283 bytes. Adding a second string sequence and trying LLVM
inline thresholds 225 through 500 retained that size, while 700 and 1000
gave 4,499 bytes. With the final probe, forced peeling gave 5,864 bytes,
unroll threshold 1000 gave 2,564 and a second O3 pass gave 1,504.
None established equal extent. An initial arm decoder also stopped at
alignment padding in the Rust final case. The replay permits decoded NOPs.

The Rust writer has one dispatch table. The target has separate initial
and steady-state paths. No target bytes are copied into Rust. No padding,
truncation or writer masks are applied. For the existing 552-byte escape
helper only, the comparison excludes four bytes per logged ELF relocation
(PLT32 or GOTPCREL). The helper's linked GOT/data targets, reserve and tree
callee equivalence, unwind equivalence, original caller type, whole ELF and
runtime behaviour remain open. The next experiment is to reproduce the
split loop with ThinLTO and recheck both tables.

## Offline replay

Use Python 3.12 with Capstone 5.0.7 and pyelftools 0.33, and rustc 1.95.0
on PATH with the Linux x86-64 standard library. Tested on macOS arm64.
From this packet under the repository root run

```sh
python3 -I replay.py | diff -u comparison.log -
shasum -a 256 -c MANIFEST.sha256
```

The optional first argument selects a separate checkout root. The replay
uses only pinned repository vendor sources in src/node-runtime/vendor,
with versions and cfg flags in replay.py. It generates the serde_core private
re-export directly and sets serde_json fast_arithmetic to 64. No build
script, object or target is run. All compilation is in temporary storage.
The vendored crates retain their original licences. New work is MIT.
