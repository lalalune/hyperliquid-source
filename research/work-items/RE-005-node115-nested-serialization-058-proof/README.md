# RE-005 #3907 · Packed calendar SizeWriter placement on Linux x86-64 #115

Target SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Worker nested-serialization-058, MIT. Base 7f21f18d2f99514a8d8d5c84635931ecb883bada.
Checked origin/main 35e1f98ed210f6f29a098700b47c42a10d8479a0 for the existing
284/290 row and unchanged reconstruction inputs. Only this packet changes.
The verifier, raw log and manifest test one replacement comparison for
node115-fp-i3926-consensus-time-size-4eca960. No new membership or gates.

## What the measurement adds

RE-008-node115-consensus-identity-batch-10 already predicted all bytes
using recorded destinations. Here the two symbol placements come from
disjoint complete scalar rebuilds. GNU ld resolves both actual PLT32
fields of a fresh Rust object before comparison. No target operand,
prior caller site table, normalization mask or instruction edit is used.
The failed preliminary objcopy single-section extraction omitted required
helper definitions. Linking the original object with absolute helper
symbols and discarding unrelated sections preserves the caller RELA input.

The child counter/Cargo.toml builds ../../node115-varint-size-state/lib.rs
under an alternate package name. The parent src/lib.rs uses the sibling
package directly for count_u64. This models checked marker and payload
increments, including the partial count on overflow. The child supplies
no independent production ABI. Its test probes frozen rows. The existing
MIT write.rs and packed_time_alt.rs are comparison adapters around the
project packed_time.rs projection. Their helper bodies are discarded.
Only the size wrapper's civil_encode_alt specialization is measured.

## Observations and interpretation

* All four assigned starts already have exact registered rows. The size
  traversal at 0x5967f70 calls the same scalar eight times. The separate
  0x5967290 peer calls both scalar forms twice each. The log lists all
  twelve relevant edges. The writer pair is outside this comparison.
* From RE-005-node115-bincode-fork-cross-cgu-reloc-placements, select the
  by-value SizeWriter u64 varint and u32 Encode specializations by symbol
  and length. Each hashed linked body occurs once in .text. Their 180 and
  119 bytes identify 0x5822b90 and 0x58220e0 independently of this caller.
  The verifier checks header entries and actual CIE references, starts
  and ranges of five FDEs, and complete linear instruction partitions
  and local branch boundaries of the caller and two peers.
* In 0x4eca960..0x4ecaa82 the signed seconds projection becomes twice the
  value for nonnegative input or twice its complement plus one otherwise.
  At 0x4ecaa1a RSI points to encoder+16 and RDX carries that integer.
  Only return tag 8 reaches 0x4ecaa37 with RSI pointing at the saved
  source word from +8 and RDX holding the original encoder. Both failures
  branch to 0x4ecaa50. This supports zigzag seconds followed by a u32
  nanoseconds count on the same state. Calendar meaning follows the
  reconstruction. No original source type or panic ABI is established.
* Fields +187 and +216 span eight bytes including two already equal
  bytes. Six raw differences become zero, 284/290 to 290/290. The log
  retains both hex images, ELF symbols, addends and helper hashes.
  Corrupting the first byte of each scalar input defeats unique lookup.
  Relinking each call separately to the other helper breaks two bytes.
  These are static comparison controls. No target execution, whole-node
  layout, unwind byte equality or new helper implementation is claimed.

## Offline replay from root

    P=research/work-items/RE-005-node115-nested-serialization-058-proof
    (cd "$P" && sha256sum -c MANIFEST.sha256)
    python3 -B "$P/verify.py" >work/058.log && cmp work/058.log "$P/offline.log"
    cargo +1.95.0 test --offline --locked -j2 --target-dir work/c058 --manifest-path src/node115-octet-record-encoder/counter/Cargo.toml

Child frozen_native_state_rows passed (1/1). make doctor passed. Before
packet creation make verify passed artifact and import checks then failed
with "Packet file digest mismatch: tools/sentinel_chain_dispatch_115.py".
Boat reported an aborted upstream update and 3,642 unrelated worktree
entries. The tool file matched HEAD and differed from origin/main.
This mixed checkout cannot establish a clean main failure. No unrelated
files repaired or staged. Full suite and registry integration remain open.
