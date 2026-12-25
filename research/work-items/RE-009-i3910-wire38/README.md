# RE-009 #3910 · Converting archived blocks and checking ommers

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Two existing windows match all 1,190 bytes after placing 28 fields, a gain of
104 raw bytes. The inputs were already relocation-qualified. No denominator,
owner or acceptance gate changes. The byte comparison is exact. The attribution
of several equal-body helpers depends on the linkage assumptions below.

| Function | Registry owner | Prior raw | Fields | Placed raw | Rejected alternatives |
| --- | --- | ---: | ---: | ---: | ---: |
| `0x176cc20..0x176ce7d` wire block conversion | evm | 561/605 | 12 | 605/605 | 36 |
| `0x432b940..0x432bb89` ommer root | foundation / vendored-crates | 525/585 | 16 | 585/585 | 14 |

## What the archive reader uses

[flow.py](flow.py) checks the point read at `0x2698f40`, stored decoder
`0x26985d0` and archive decoder `0x1968f20`. Both MessagePack arms call
`0x41d5d90` through the same relative slot `0x64e25a8`. The admission
routine calls the first subject through a GOT entry and the second directly.
See [archive admission](../RE-009-i3910-archive-checked/README.md) for its
other callers, genesis override and rejection logic.

The first subject rearranges the header and three body fields. The conversion
loop at `0x176ef00` advances by 304 input bytes per signed pair and 336 output
bytes per signed envelope. Its indirect call reaches `0x176d6c0`. A five-way
table at `0x481548` selects five different blocks. The normal exits write
the input tag 0 through 4 to the result and zero its second word. These tags
correspond to Legacy, EIP-2930, EIP-1559, EIP-4844 and EIP-7702 in the
[wire types](../../../src/node115-db/archive-block/transaction.rs).
[predictions.json](predictions.json) records 78 instruction checks across
the caller, two subjects, collector and five-branch converter. The transaction
branch checks establish the dispatch and stores, leaving detailed conversion
of each variant outside this comparison.

| Field | Wire offset | Converted offset |
| --- | --- | --- |
| Header | 0 | 0 |
| Supplied 32-byte hash | +0x300 | +0x309, after the initialized cache state and tag |
| Transactions | +0x320 | +0x330 |
| Ommer headers | +0x338 | +0x348 |
| Optional withdrawals | +0x350 | +0x360 |

The conversion initializes the hash cache to state 2, tag 1, with both
halves of the supplied value. Admission reads it at stack offsets
`+0x3d9` and `+0x3e9` relative to a result based at `rsp+0xd0`. The
separate slow header hash must agree before calling the ommer helper.
The latter consumes the pointer and count at `rsp+0x420` and `rsp+0x428`.
It returns the empty list hash on zero count. Otherwise the length and encode
loops both step by `0x300`, and the outer list selects long form at 56 bytes.
Admission rejects nonempty ommers even if their hash matches.

The [actual archive implementation](../../../src/node115-db/archive-block/checked.rs)
uses `OnceCell::with_value`, collects converted signed pairs and moves the two
remaining vectors. [controls.rs](controls.rs) checks the offsets and sizes,
selected fields and signatures for all five variants, order with 0, 1, 5 and
13 items, unchanged ommer and withdrawal pointers, absent and present-empty
withdrawals, all 32 independent supplied-hash byte errors and named and compact
MessagePack truncation and corruption. A separate outer-list encoder checks
the production library on Header arrays and generic single-byte items at
0, 1, 55, 56, 255, 256, 65535 and 65536. The short synthetic inputs exercise
generic RLP boundaries. Real Header values are much larger. The independent
encoder shares individual item encoding and standard hashing with the crate.
Six new tests and the original cache test passed. No behavioral discrepancy
was established in this scope.

## Evidence and inference

[capture.py](capture.py) projects ten functions from fresh post-ThinLTO
`hlevm` objects built from the [existing harness](../RE-011-node115-evm-block-node-176cc20/harness/).
The 605-byte body and all twelve symbol, kind and addend records reproduce
its original object. The harness models layout and cleanup scopes with
stand-ins. Its hash and transaction implementations do not supply the archive
semantics. The [previous Alloy probe](../RE-002-i3929-elf-bufmut-tables/README.md)
supplies the 585-byte compiler body, field metadata and compiler CFI. Four
additional peer roles use independent archived objects from the trie-root
and header census packets. One further role uses the 405-byte owned-vector
wrapper from the Alloy RLP census. The archived source and tool inputs are
pinned in [INPUTS.sha256](INPUTS.sha256).

[replay.py](replay.py) consumes only [compiler.json](compiler.json) during
placement. The archived raw operands, prior rows and subject comparisons
are read for validation after predictions are fixed. [pair.py](pair.py)
authenticates the file and skips the two index rows using predecessor
ends rounded to 16. It excludes both whole bodies, both index rows, both
FDEs and the complete adjacent LSDA gaps. Reads intersecting these ranges
fail. Fills of 0xcc and 0x90 must give identical witnesses, bytes and frame
predictions. This is a check on data dependence with known function starts
and sizes. Earlier published results are available to the author.

* The sole 463-byte reverse conversion and 427-byte collector matching their
  compiler bytes outside their own fields select shared Rust symbols.
  The reverse conversion picks one of 20 block drops, one of 27 header-vector
  drops and one of seven initializers. The selected block drop calls one of
  five body drops at both sites. That body drop independently references the
  selected header-vector drop. Initialization table offsets 24 and 32 lead
  to functions that reference the admission header hash. The dynamic imports
  confirm memcpy and unwind resume. This assumes the shared symbols in the
  fresh object correspond to shared definitions in the node.
* Header encode and payload length each have a unique match and the slow
  header hash ties them together. The transaction and receipt root objects
  independently identify the same 376-byte writer table. Its 45 methods
  including the drop entry refer to 22 distinct bodies. Eighteen bodies
  have direct callees, all the same reserve helper. The unique empty root
  in read-only data is the standard Keccak-256 of the RLP empty list byte
  0xc0. The PC32 addends +12 and -4 select the upper and lower halves.
* Eleven of twelve Header panic Locations already belong to the payload
  method. The remaining column-nine Location fits the final length addition.
  Six RLP accumulation Locations have the same coordinates. The receipt
  root references just one, beside its list-length site and sharing the
  writer table above. This assumes common code generation for the two list
  helpers and the two root writers. The compiler and target still differ in
  line numbers, 452 versus 455 for header.rs and 443 versus 409 for encode.rs.
* The transaction trie reaches a 339-byte borrowed hash wrapper. All six
  405-byte owned wrappers share its first seven external operands. One is
  immediately next under 16-byte alignment. It is also the only one with no
  surviving RIP-relative word ending at its address anywhere in the remaining
  text and no relative dynamic pointer. All five rivals have other decoded
  calls. This inference assumes adjacent related instantiations and retention
  through a reference in the withheld code. Arbitrary synthesized addresses,
  exported or otherwise retained functions and different code generation can
  defeat this rule. The original Alloy probe still emits a 175-byte callee
  here. Neither the called implementation nor the panic data is promoted.

The two physical FDE gaps each span 80 bytes. The compiler programs require
four trailing DW_CFA_nop bytes added for the conversion and four removed for
the library. The CIE, Rust personality, index rows, linked FDEs and both
56-byte padded LSDAs agree. The conversion's 156-byte exception-table gap
allows 26 aligned starts. Taking the first after the header-vector drop
matches and agrees with the compiler's same-unit section order. The gap
alone cannot force this choice. The library has only one possible start.
Eight and nine call sites are preserved. Final body comparisons use no masks.
[comparison.json](comparison.json) includes the original differences, rejected
rival destinations, one-byte shifted symbols, the wrong upper constant half,
extent checks and perturbations at every body and frame byte.

## Offline replay

Run at repository root with the pinned node present. Static replay used
Python 3.12.14, Capstone 5.0.7, pyelftools 0.33 and NumPy 2.4.4.
[prior.json](prior.json) stores the two previous rows. [shards.sha256](shards.sha256)
identifies the pre-integration shards and is historical after registration.

```sh
set -eu
p=research/work-items/RE-009-i3910-wire38
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
```

For fresh builds use Linux x86-64 with rustc 1.95.0 and the locked offline
sources available. Only the independently authored tests run. No captured
program, chain interaction or hosted environment is required.

```sh
d=$(mktemp -d)
bash "$p/build.sh" "$d/conversion"
bash "$p/check-rust.sh" "$d/archive"
python3 -B "$p/replay.py" --export "$d/replayed" --proposals "$d/replacements.json"
```

[build.log](build.log), [replay.log](replay.log) and [rust-tests.log](rust-tests.log)
record the rebuild, static comparison and test runner. The Rust checks used one
low-priority CPU on an existing Boat container. A private overlay supplied
the current archive sources, base sources, lockfile and DB manifest over a
read-only dependency tree. The original remote DB manifest lacked a shlex
dependency and was replaced only in the overlay before the locked build.
[sources.sha256](sources.sha256) pins the actual four crate files and the
relevant Alloy sources. The test runner appends the tests to a disposable
copy of checked.rs to reach private assembly, selecting the Serde rlib with
derive enabled and making the existing transitive RLP library available
for test assertions. Existing dependency warnings were emitted. The tests
and these two placements provide no full-node or Storage completion claim.
