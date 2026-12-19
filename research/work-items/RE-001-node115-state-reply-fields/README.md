# RE-001 #3929 · MessagePack fields for state and replies

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ea08a19031. Static only. Ten previously unallocated s3 FDEs.
All are rmp-serde dependency windows. Components below are caller-based
research allocations only. No gate change.

## Evidence

ELF VAs, exclusive ends. census.json preserves caller blocks, original
bytes, offsets of all differences, CIE and CFA, symbol bindings, literals
and helper comparisons.

| Field | Target | Direct calls | Raw | Stable |
| --- | --- | --- | --- | --- |
| M, b, c | 0x4e0bb40..0x4e0bdae | 0x4d95b6c, 0x4d95ba3, 0x4d95bdd | 563/622 | 550/550 |
| hardfork | 0x4e0bdb0..0x4e0bee0 | 0x4d6daae, 0x4d93101 | 271/304 | 264/264 |
| data | 0x4e0c110..0x4e0c23f | 0x4d905b7 | 278/303 | 271/271 |
| id | 0x4e0d7a0..0x4e0d8d0 | 0x4e0c1f9, 0x4d75d1c | 271/304 | 264/264 |
| time, prev_time | 0x4e0da40..0x4e0daa9 | 0x4d93250, 0x4d93278 | 99/105 | 97/97 |
| proposer | 0x4e0dfc0..0x4e0e069 | 0x4d6dac9 | 155/169 | 153/153 |
| t | 0x4e0dbf0..0x4e0dc4b | 0x4d95c6b | 86/91 | 83/83 |
| governanceProposal data | 0x4e0bee0..0x4e0bfee | 0x4d8ed0f | 257/270 | 254/254 |
| token data | 0x4e0c9c0..0x4e0caa8 | 0x4d8f64b | 223/232 | 220/220 |
| broadcaster | 0x4e0db30..0x4e0dbf0 | 0x4d75a90 | 183/192 | 180/180 |

The first seven field writers check the named flag at +0xb. The outer key is either
in a PC-relative literal or supplied by the caller. The key writer at
0x57cf860 reports success with tag 2. The nested structures use
0x57ce100 or 0x57ceba0 and pass unsigned values to 0x57d00b0.

* Exchange. The three calls in 0x4d95850 pass addresses +0x50, +0x78,
  +0xa0 and keys M, b, c. Each group reads five words. The header count
  tests for nonzero words and the five branches independently omit zeros
  under t, s, c, u, l. The path through Locus.ctr.ac is documented in
  RE-009-node115-rmp-locus-ctr-ac-root. The same parent supplies t at
  0x916818 and a bucket at +0x18 to 0x4e0dbf0. RE-001-i11362-w16n15-counter-field
  previously matched that wrapper using two external contracts. This
  build uses real rmp and a derived bucket writer, with zero and epoch
  omission checks. Keeping Bucket::serialize separately reachable
  yields the observed tail transfer at +59. Without it the probe inlines
  the value and produces 442 bytes. The value helper at 0x5184a30
  still differs (393 versus 392 bytes).
* ABCI. The hardfork source words come from +0x28 and +0x30 in the
  writer at 0x4d6d890 and +0x18 and +0x20 at 0x4d93030. The first caller
  also passes +0x44 for proposer. The hex conversion uses 20 input bytes,
  capacity 42 and trim zero through slot 0x64e4d08, RELATIVE to 0x2eabb50.
  The second caller passes +0x60 and +0x6c with time and prev_time.
  The clock helper at 0x5307510 formats the date, T and time of day.
  See RE-009-ctx-encoder-115 and RE-009-node115-context-clock-string-writer.
* Action dispatch. The delayed tag at 0x91713a leads to a payload at
  +8 in 0x4d8fcd0. Its data writer loads delayedUntil at +0x10 and
  passes words +0 and +8 to the id writer. See RE-017-abci-res-variants-115.
  A second caller at 0x4d75be0 passes +0x100 and +0x108. The id writer
  emits height and tx_index. Its instruction layout also fits hardfork,
  but that writer emits version and round. The object symbols, source
  offsets and all three literal bindings are checked separately.

The last three are owned-buffer action-dispatch specializations. The
named flag moves to +0x1b. Each writes the fixstr marker and key inline
and can reserve capacity twice through 0x5963a10. The success writer
0x4d8ead0 combines the first 16 bytes at 0x91711f with al, then calls
the data field that converts 32 bytes to hex with capacity 66 and trim
zero via the same GOT slot as proposer. The token arm passes a word
from +8 to another data writer that calls 0x57cfd20. For broadcaster,
the parent at 0x4d75830 calls action serialization at 0x4d75951 and
passes +0x125 to the field writer. The latter tail-jumps to 0x5482ec0,
which emits the tags Evm and Broadcaster. The adjacent borrowed parent
0x4d75be0 references action, is_frontend and expires_after. These are
consistent with a delayed action. The enum probe models the observed
branches using a 32-byte hash and an address newtype. Its names and
precise payload types are inferences.

## Reconstruction and limits

The MIT probe uses the borrowed fallible buffer and address wrapper
of RE-001-node115-outcome-sub-deployer-rmp. The field boundaries,
chrono NaiveDateTime and payload types are hypotheses. Two clean
builds agree. Ten relocation-qualified, zero raw-equal, zero unmatched
in this selection. 2386/2592 raw and 2336/2336 stable. Masks cover
48 PLT32, 14 PC32 and two GOTPCREL fields, four bytes each, addend -4.
Each individual stable-byte flip fails. Changing the low bit in each
masked operand survives normalization and changes its destination.
A shortened frame fails. No LSDA or vtable call in these ten bodies.

The nested id call reaches the same compiled symbol compared in its
own row. The hex and reserve helpers agree outside object relocations. Probe versus
target lengths differ for borrowed write_str (1307/1201),
write_uint (1980/405), collect_str (325/337), owned write_str
(532/650), write_uint (926/901) and Origin (399/505). The two
735-byte length writers differ even after relocation normalization. No additional helper credit. The parent bodies, actual
serializer configuration, helper partitioning, formatting vtable and
transitive placement remain open. Next compare the owned delayed and
id counterparts at 0x4e0c590 and 0x4e0f640.

## Reproduce

Linux x86-64 from repository root, Rust and Cargo 1.95.0, Python 3.12.3,
Capstone 5.0.7. Cached chrono 0.4.45 and impl-serde 0.4.0, vendored
paths in probe/Cargo.toml. ThinLTO, 16 codegen units, opt-level 3,
overflow checks, saved objects. The comparator uses the ELF reader
from RE-002-node115-json-l1map-pair-seq and tools. No executable run.

```sh
p=research/work-items/RE-001-node115-state-reply-fields
python3 -B "$p/census.py" work/borrowed-state-clean --build
python3 -B "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial generation adds --write to the census and --register to the
registration step before make catalogue.
