# RE-009 #3910 · Five archive dependencies, including the SystemTxWire byte error

Linux x86-64 node #115 only, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF analysis plus tests of independently compiled Rust on synthetic inputs.
No captured process ran. No Storage ownership or milestone change is requested.

## Result

Five existing Foundation bodies in the [RE-011 census](../RE-011-alt-evm-decoders/)
match **5,227/5,227 bytes with empty masks**, up from 4,924/5,227.
All 81 operands were placed using disjoint data and code. Each rebuilt compiler
frame agrees with the corresponding complete FDE on range, CFA program, CIE,
personality, LSDA and types. The call sites below come from the
[Storage edge ledger](../RE-009-i3910-storage-integration/edges.tsv).
The first three are Storage calls and the last two are dependency calls.
Addresses are ELF virtual addresses.

| Caller PC | Start | Role on this path | Raw before | Exact | PC32 / PLT32 / GOTPCREL | File offset |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| `0x196a335` | `0x1b772a0` | FixedBytes of length 20 | 1,929 | 2,055 | 11 / 12 / 10 | 0 |
| `0x196b247` | `0x22a59a0` | Option of Address | 257 | 265 | 1 / 1 / 0 | 2,055 |
| `0x3916538` | `0x31a0a10` | variable Bytes | 2,012 | 2,137 | 11 / 12 / 10 | 2,320 |
| `0x267fe4e` | `0x2d23580` | SystemTxWire deserialized from u8 | 114 | 133 | 3 / 1 / 1 | 4,457 |
| `0x5b4dfc4` | `0x5b1ccc0` | TransactionWire drop inside the system vector | 612 | 637 | 1 / 0 / 7 | 4,590 |

[previous.json](previous.json) retains complete prior rows verified at
`033adbcff892e50f49935dc2e744d6922a7ad80b` and
`49bd592fdcd0d9d4d4c80d981ad292c909b182c2`. The proposed sidecar preserves all
five identifiers and owners. Four belong to vendored crates and the final one
belongs to rust-core. The two corrected labels name the specific roles on these
incoming paths. Other copies or aliases can have the same instructions.
The excluded `0x17b82e0` is outside this work.

## Why two labels changed

The [initial prediction](initial.json) used the census label
`TransactionSignedWire` at `0x2d23580`. Four sibling error handlers agreed on
the signed type table `0x642c698`. That produced a wrong body hash, with three
raw differences at offsets 39, 40 and 41. The former mask accepts the wrong
type. The unplaced 133 bytes alone do not distinguish these visitors.

[system.json](system.json) records the second, caller-driven experiment.
The archive reader at `0x1968f20` calls `0x196d300` twice. The compiler shape
of that vector decoder has 30 matches. Its binary and ordinary sequence arms
have just one match each. They identify the same vector.

* The binary arm at `0x267fd40`, 649 bytes, names
  `SystemTxWire::deserialize::<U8Deserializer<rmp_serde::decode::Error>>` in
  its +271 compiler relocation. The separately emitted `visit_u8` has a
  different section and symbol but identical raw code, operands and unwind data.
* The array arm at `0x2689540`, 647 bytes, calls the 9,443-byte SystemTxWire
  reader `0x1be2370`. Its four uses of three different error methods all select
  `0x644faf8`. That table names `0x2d4a6f0` and the literal
  `struct SystemTxWire`. The associated zero-sized table, formatter and literal
  are independent compiler sections. No other table is needed to select this
  result.

For `0x5b1ccc0`, the unplaced drop body from RE-011 bears a signed wrapper
name. The 431-byte [system vector](../RE-009-i3910-row-link/objects.json)
instead names the transaction itself at +101, an optional receipt at +293
and SystemTxWire at +400. Each vector element spans 288 bytes with the
transaction at zero and the receipt at 224. The independent
[TransactionWire object](layout.json) below emits the same 637 bytes. This
proves the transaction role on this edge. The code can also serve a wrapper
whose other fields need no destruction.

## Link reconstruction and assumptions

[inputs.py](inputs.py) extracts only pre-link compiler sections and field
triples from the census. [objects.json](objects.json) holds the four earlier
typed compiler sections and child objects. The first three readers use the
same bytes and fields as the census. The first 133-byte experiment uses the
signed visitor, with both alternative system sections preserved separately.
The layout probe supplies the fifth matching section and jump table.

[verify.py](verify.py) checks the node digest, overwrites all five entire
bodies and removes their FDE starts from the search index. It repeats the
experiment with zero and trap fills. [predict.py](predict.py) first repeats
the original hypothesis, then derives the replacement visitor from the
external vector graph. The two plan digests are fixed before comparing to
the intact image. This is retrospective work on a known executable. The
historical hashes were available and revealed that the first hypothesis was
wrong. The search does not read an operand from any of the five bodies.
The [final plan](prediction.json) gives each destination, symbol base and
signed displacement. For each compiler field the linker writes `S + A − P`
into its four zero bytes, where `P` is the field address. The remaining
compiler bytes are unchanged in [placed.bin](placed.bin).

* Both MessagePack switches have 225 and 18 entries. All 243 signed offsets,
  including the restarted base at +900, identify one table per reader in
  `.rodata`. The second PC32 addend is 896. The drop table has four relative
  destinations at +43, +312, +71 and +158. Eight disjoint normalized copies
  agree on those labels and on all 56 deallocation references. The typed drop
  table agrees independently. The slot resolves to the existing 165-byte
  [_rjem_sdallocx comparison](../RE-002-node115-jemalloc-source-link/).
* Short reads and panic descriptors come from immediate FDE neighbors.
  The compiler path lengths differ between builds. The verifier checks the
  #115 path, line and column. Two fixed peers and two 2,070-byte variable
  peers agree on their respective numeric slots, overflow calls, UTF-8 helper,
  cleanup and unwind. Each numeric family has twelve callbacks sharing one
  Expected table. The only 718-byte lookalike for the variable numeric child
  expects `struct EvmRpcConfig`. The chosen child is 715 bytes. That separate
  helper remains a codegen mismatch.
* The fixed reader's two generic error templates have 1,495 and 1,659 shape
  matches. Three each format the constants 20 and 40. The archive error
  formatter selects one each. The unique 681-byte sequence method anchors
  two other visitors within 8 KiB. The option and fixed sections share a
  short-read symbol, and the option's non-nil child is the entire fixed section.
* The unique 577-byte variable method anchors three helpers within 4 KiB.
  Locality and shared formatter use are placement assumptions. For +304 two
  methods have identical code after normalization. Both outside pairs have
  one user per method. In the held-out family a second format already calls
  `0x3eeaac0`, leaving `0x3eeabb0` without a visible direct user. The prediction
  explicitly assumes distinct live methods in that pair too. A linear
  FDE-based direct call and jump search cannot exclude every indirect use.
* The variable cleanup helpers pass an address to the I/O destructor.
  Their sibling templates pass a value. The search recognizes ADD in place
  of MOV only in these **outside** helpers. Both neighboring error callers and
  the result cleanup select `0x3025e80`. The choice leaves the five original
  compiler sections intact.

## Independent transaction layout experiment

The current [transaction module](../../../src/node115-db/archive-block/transaction.rs)
decodes a six-field wire record and immediately stores Alloy's 136-byte
`SignedAuthorization`. Its 644-byte drop body has a final release field at
+602. [retained.patch](retained.patch) tests retaining the 128-byte wire
record. [checked.patch](checked.patch) moves conversion to the checked
transaction boundary. Both patches are for private copies only.

The writer provides evidence independent of drop code. The
`authorizationList` key handler `0x5b69490` transfers to `0x52818e0`. This
walker shifts the count by seven and steps by 128. The six-field writer
`0x5b64580` addresses chain ID, address, nonce, parity, r and s at byte offsets
0, 104, 96, 124, 32 and 64. The retained Rust record has exactly these offsets.
[drop_proof.py](drop_proof.py) checks those instructions and literals while
the five functions remain hidden. The independent retained body shifts the
capacity by seven at +587 and moves the final release to +595. It matches
the registered compiler shape, complete frame and all 637 placed bytes.

The [paired Rust tests](layout-tests.rs) rebuild both versions of the archive
module. Six list lengths through 256 cover all parity bytes, named and
positional MessagePack, round trips and conversion to the checked transaction.
For 411-byte and 575-byte inputs the two versions agreed on all proper
prefixes and every single low-bit mutation. The first run expected a 208-byte
transaction and failed. Both Rust layouts measured 224 bytes, consistent with
the receipt offset. [layout-first.log](layout-first.log) retains the failure.
[layout-tests.log](layout-tests.log) records the corrected run. The earlier
patch had a single space on empty context lines. Its applied source is
unchanged. The original test differs only in the two 208-byte expectations.

This experiment demonstrates an in-memory representation and release-code
difference. It did not demonstrate any difference in accepted payloads for
these examples. Production adoption would change the Rust type of a public
field and the point at which Alloy values are constructed. The patches are
separate from the registered byte comparison and are not applied to production.

## Tests and replay

[contracts.rs](contracts.rs) exercises both error names on every possible byte,
fixed and variable input lengths, truncation, nil and hex decoding on the
actual reconstruction. The fixed array visitor merits a boundary test. It
requires 20 successful reads and rejects a valid 21st u8. If the announced
21st element fails to decode, the probe can instead drop the error and accept
the first 20 bytes. A remaining count still fails. The checks in
[comparison.json](comparison.json) trace the two different tag-9 tests, seven
cleanup branches and the caller's remaining count check. See
[contracts.log](contracts.log) for four passing tests.

The comparison rejects six corrupted outside inputs, 23 alternate placements,
all 5,227 individual low-bit changes and every one-byte shift of the 81 fields.
All 81 shifts would pass the old masks, which covered 324 bytes. The
[Linux replay](offline.log) runs Python both normally and with optimization.
Python 3.12, Capstone 5.0.7 and the standard repository tools suffice for replay.
From the repository root run the following commands.

```sh
p=research/work-items/RE-009-i3910-alt39
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
mkdir -p work
out=$(mktemp -d work/alt39-replay.XXXXXXXX)
python3 -OB "$p/verify.py" --export "$out" --propose "$out/replacements.json"
cmp "$p/placed.bin" "$out/placed.bin"
cmp "$p/comparison.json" "$out/comparison.json"
```

The separate sidecar has SHA-256
`3bc8c146de7db7fcd6f1eb494874f5e4c6746fa41ebe8a51c9920239d1be3cd5`.
No command above changes a registry. The comparison is bounded to these five
complete functions. It gives no new denominator, recursive dependency closure,
source-level identity for all uses or whole-ELF equivalence.

## Compiler provenance and optional rebuild

This pass used a single low-priority Linux CPU. It read the prior cached
post-ThinLTO objects for a five-unit variation of the
[archive probe](../RE-009-i3910-decode-followup/) and the
[journal reader](../RE-009-i3910-journal-more/) `decode` directory.
[extract.py](extract.py) reads those ELF objects with pyelftools 0.33 and
records hashes, relocation symbols and compiler frames. [extract.log](extract.log)
lists the complete sections. The six archive inputs are pinned in
[typed.sha256](typed.sha256). The archive patch applies to
[decode-reference](../RE-009-i3910-decode-reference/). The writer inputs use
the preceding journal recipe including its recorded dependencies and controls.

The layout probes and both Rust test suites were freshly compiled using
rustc 1.95.0, LLVM 22.1.2 and cached locked rlibs. The source staging,
two independent layout compilations, stored object extraction and verifier
were exercised here. The full dependency graph was not rebuilt in this pass.
Given an existing Linux Cargo target `target` from this archive recipe,
`archive_deps` containing its saved post-ThinLTO objects, `journal_decode`
from the earlier journal build, and a fresh output directory `out`, use

```sh
src=src/node115-db/archive-block
bash "$p/rebuild.sh" --source-only
python3 -B "$p/extract.py" "$archive_deps" "$journal_decode" \
  "$out/objects.json" "$out/system.json"
bash "$p/contracts.sh" "$target" "$archive_rlib" "$out/contracts"
bash "$p/layout.sh" "$src" "$target" "$out/variants"
python3 -B "$p/layout-extract.py" "$out/variants" "$out/layout.json"
bash "$p/layout-tests.sh" "$src" "$target" "$out/layout-tests"
```

`archive_rlib` is the matching libnode115_archive_block rlib under
`$target/x86_64-unknown-linux-gnu/release/deps`. The original dependency hashes
are in the Rust logs. [replay-build.log](replay-build.log) records both sizes,
all release fields and the two compiler frame programs. For a fresh offline
rebuild with the dependencies of both earlier tasks cached, run
`bash "$p/rebuild.sh" --full`. The script can also take an existing
`journal_decode` directory instead of `--full`. It checks compiler bytes,
relocation triples and frame records separately from path-dependent object
names and build hashes. Only synthetic test executables run.
