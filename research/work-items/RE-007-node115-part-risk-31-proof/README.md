# RE-007 #3916 risk lookup placement on Linux x86-64 node #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Boat's automatic
fast-forward failed on missing Git object 4a0ae78878776c0e0cba2945bd3fdebedb1eb787.
The crate, vendor directory, byte catalogue and PROGRESS had no diff against
origin/main `668936e31c520e6c4940a0b963c5bbdc6ecee29a` at review.
Local integration submission only. GitHub PR counts and integration suite
remain with the coordinator.

## Question and result

Can independent placements explain the six remaining fields of the two
registered callers of IndexMap hash and core lookup? This evidence-only
change adds a verifier, compact logs and checksums. Candidates for review
against RE-007-i3916-risk-relocations-wave1 are below. No ownership or gate edits.

| VA range (exclusive end) | raw ET_REL equal | registered equal | placed equal |
| --- | ---: | ---: | ---: |
| 0x3c068c0..0x3c0697f row | 177 | 181 | 191/191 |
| 0x3c06b50..0x3c06c08 asset | 170 | 174 | 184/184 |

The two existing GOT placements are independently rechecked. The six new
four-byte fields resolve 20 differing bytes because four high bytes already
agree. These are full FDE instruction comparisons with no final masks.
No executable is constructed from target bytes.

## Observations and method

The verifier reads the authenticated ELF's .eh_frame_hdr and checks the
PC-relative start and range in each FDE. Capstone consumes both functions
and the intervening peer 0x3c06980..0x3c06b46 completely and checks local
branch destinations. The log records selected instructions and incoming
GOT calls from two other FDEs. It includes the original compiled hex and
ELF RELA tuples (offset, type, symbol or section, addend) for both wrappers
and their core helpers.

The original lookup packet already identified destinations from disassembly.
This replay selects them without using either wrapper's instruction bytes.
It uses the following independent constraints before comparing either body.

* The intervening registered peer performs two lookups. Its only repeated
  direct callee is the registered IndexMap hash at 0x47172c0.
* For each PLT32 get_index_of symbol, the compiled 244-byte helper has
  212 fixed bytes after excluding only its eight ELF relocation fields.
  Of 125 same-size .text FDEs, exactly one matches each signature.
  Row selects 0x3ed2280, also called by the peer. Asset selects 0x3ed2b10.
* The object's PC32 Location has a file pointer relocation to indexmap
  2.10.0 src/map.rs and line 762 column 26. Comparing normalized vendor
  suffixes and coordinates yields five RELATIVE-backed records. Only
  0x6493b30 is referenced by a RIP-relative LEA in the peer. The registered
  panic_bounds_check symbol resolves to 0x1680cbf with a unique GOT slot
  at 0x64df620, also used by the peer.
* For each wrapper the comparator checks all fixed intervals and independently
  compares each signed little-endian field to S + A - P, using the GOT
  slot as S for GOTPCREL. Controls reject each of four alternate Location
  records, the other core, an actual ET_REL input with first addend corrupted
  from -4 to -3, and a one-byte truncation. An initial diagnostic expected
  truncation in a fixed tail but the last byte is in the GOT field.
  The verifier now checks extent first.

Both unsigned jae edges after cmp rdx,rbx include equality in the panic
path. The ordinary miss stores 4 or 24 at output +1. The existing Rust
tests check layout, empty, singleton, hashed paths and extreme keys.
The recovered Book, Row, Asset and error names remain layout or semantic
inferences. The crate's other_* and raw_* keep methods out of line.
They are outside the comparison. The local hash body is 355 bytes versus
371 in the node. Its placement uses the peer and foundation registration.
This proves neither hash body identity nor the core helpers' own relocation
fields, path string identity, unwind byte identity, whole-node equivalence
or a full risk path. No captured code was executed.

## Replay from repository root

The MIT crate src/node115-risk-indexmap-get-or-err uses its real Cargo.lock
and sibling node115-risk-spot-hold-release/vendor copies of indexmap 2.10.0,
hashbrown 0.15.4 and equivalent 1.0.2. The verifier runs two independent
cargo +1.95.0 rustc --offline --locked --release -j2 builds with temporary
target directories under work/ and --emit=obj. Release uses opt-level 3,
one codegen unit and overflow checks. Both wrapper sections and RELA tuples
must repeat. Version details are in offline.log. Anonymous section names
may vary with build paths.

```sh
make doctor
make verify
p=research/work-items/RE-007-node115-part-risk-31-proof
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-risk-indexmap-get-or-err/Cargo.toml --target-dir work/r31
python3 "$p/verify.py" >work/r31/replay.log
diff -u "$p/offline.log" work/r31/replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Doctor and verify passed on the base. rust.log contains the selected cargo
test result lines. No catalogue generation or inventory changes.
