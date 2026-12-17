# RE-001 #3914 · Pending-agent deadline collection and owner compaction

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2d65fbbc2e`. Two complete FDEs at 0x3d96e50..0x3d97260 (1,040 bytes) and
0x39139b0..0x3913c00 (592 bytes).
Static comparison only. The Rust probe has no captured runtime dependency.

## Observation and interpretation

The pending cleanup call at 0x3be86a7 reaches 0x3ed2e10. Its call at
0x3ed2e30 enters this loop. Each owner bucket has a 56-byte stride. The
first loop scans for an empty row after cleanup. The second loop continues
the scan and moves surviving rows into holes. Within each pass, the code
initializes a vector, iterates an ordered set until exhaustion, checks
the remaining length, checks the vector's capacity niche and conditionally
folds the vector into an output set. Empty buckets take the tree drop path.
The [pending cleanup dossier](../RE-001-node115-agent-erase-source/pending-cleanup/README.md)
binds the map to tracker +0x120 and the output to the reverse and nonce passes.

The iterator at 0x39139b0 compares a signed date at +20 followed by unsigned
seconds and fractions at +24 and +28. A strictly later deadline survives.
Equality extracts the address. The [primary-agent loop](../RE-001-node115-l1shared-low-main-prune/README.md)
keeps the row at equality. These are separate predicates.

## Rust reconstruction

The probe models the rows as IndexMap of owner address to a BTreeSet of
(address, timestamp) pairs. The per-row closure returns a keep flag and
an optional vector. The probe always returns Some, including for an empty
vector. The runtime capacity check survives optimization. A second closure
captures the clock reference. Without that closure the build still had
1,040 bytes but lacked a pointer load before filling the iterator state.
The simple version that extended an unconditional vector produced 1,048
bytes. These source choices and the names of the types are inferences.
Library users of Vec::push for addresses and u64 keep grow_one in a
separate crate and expose the allocation layout at its call boundary. No source
grouping or codegen unit count is claimed for the production build.

The credited Vec::retain_mut instance contains the inlined l1-shared logic
for collecting and merging the expired addresses and removing empty owners.
The second instance is ExtractIfInner::next with the inlined pending
deadline test and address collection. Attribution follows the inlined
agent-link pass in #3914. No separate credit for generic tree operations. No gate change.

## Comparison

Both builds use rustc 1.95.0, Rust 2021, 16 codegen units on the binary,
opt-level 3, ThinLTO, overflow checks and vendored tikv-jemallocator 0.6.0,
chrono 0.4.38 and indexmap 2.7.1. The linked .text and extracted records
must agree. In the outer loop, all 988 non-relocation bytes match. Only the 13 four-byte
displacements from .rela.text with addend -4 are excluded. Both linked
bodies, all raw differences and resolved operands are in records.json.

| Offsets | Kind | Target and checks |
| --- | --- | --- |
| 227, 684 | PLT32 | 0x35c0cf0, B-tree lower_bound |
| 303, 751 | PLT32 | 0x39139b0, ExtractIfInner::next with the inclusive expiry predicate |
| 391, 842 | PLT32 | 0x3d3a760, IntoIter::fold on the collected vector |
| 447, 863 | PLT32 | 0x392ffe0, BTreeMap drop with 0x170-byte leaf allocation |
| 930, 1028 | GOTPCREL | 0x64df4a0 to sdallocx through RELATIVE on both sides |
| 972 | GOTPCREL | 0x64df568, memmove via GLOB_DAT |
| 992, 1036 | PLT32 | 0x63f0a50, _Unwind_Resume via PLT and JUMP_SLOT |

Destination checks include the compiled symbols, call forms and repeat
sites. The four tree helpers have matching extents. Their diagnostic
comparisons exclude their own compiled relocation fields. Lower bound,
extraction and fold have no other differences. Tree drop has 14 differing
bytes from two reordered pairs of independent moves.

## Extraction iterator

Borrowing both tuple members in the first probe left 90 differing bytes
at offsets 123 through 229 in the iterator. Destructuring the referenced
tuple by value reproduces its register selection and alignment while
preserving the outer loop. All 584 non-relocation bytes match, including
the date SETG, seconds SETA and nanos JA. Both incoming calls in the outer
loop resolve to this symbol. The verifier retains the two raw bodies and
checks the only two four-byte displacements with addend -4.

* At +443 GOTPCREL addresses RawVec::grow_one. Both GOTs use RELATIVE,
  with slot 0x64e9588 resolving to 0x43bc600 on the target. Both grow
  alignment-one, 20-byte elements with minimum capacity four. The
  48-byte probe function calls grow_amortized. The 100-byte target
  function inlines the growth calculation.
* At +529 PLT32 resolves to remove_kv_tracking at 0x35bcbf0. Its
  669-byte body matches outside its two internal call fields.

The growth and tree removal helpers have no registered windows here.
Full helper identity, transitive calls, unwind data and component identity
remain unresolved.

## Offline replay

```sh
p=research/work-items/RE-001-node115-l1shared-low-pending-prune
python3 -B "$p/verify.py"
python3 -B -m unittest discover -s tests -p test_l1shared_low_pending_prune_115.py -v
CARGO_HOME="$(mktemp -d)" CARGO_TARGET_DIR="$PWD/work/pending-tests" cargo +1.95.0 test --offline --locked --manifest-path "$p/probe/Cargo.toml"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier reuses the nonce sweep packet's static ELF reader. Use
`--write` to refresh the record and compiled body. Controls change each
byte on either side and each relocation kind. Tests substitute a different
import and redirect the extractor to fold while changing the associated
record. Rust tests check equality, one nanosecond either side, duplicate
addresses, empty owners, stable compaction and 2,048 pending entries
across a leap-day boundary. The next open question is the parent cleanup
loop's remaining register assignment at 0x3be8660.
