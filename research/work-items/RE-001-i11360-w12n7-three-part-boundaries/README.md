# RE-001 / #11360 / #3929: three-part greeting payload boundary replay

Component: transport / serialization. Worker 7. Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
New code and documentation are MIT. Baseline and tools are in `environment.log`.
Only this packet is changed; no progress gate or numerical reconstruction credit
is requested.

## Bounded gap and prior work

The new question is whether the complex greeting's three-part writer agrees
with its sizing pass **with real interpreted scalar helpers**, and what remains
in the size counter when any of the three fixed-block additions overflows.
The selected previously untested behavioral edge is `0x5b3e45d`, reached from
`0x5b3e365`, `0x5b3e3bf`, and `0x5b3e415`. This is not a newly discovered schema
or an uncovered compiler window.

The prior `RE-005-node115-serialization-size-record-encoders` and
`RE-005-node115-serialization-vec-writer-twins` packets establish compiler
comparisons with helper stand-ins. The prior
`RE-017-node115-greeting-encoder-source` packet establishes the typed schema,
including three fixed parts, with schema-derived tests. Neither supplies this
paired interpreted writer/sizer replay and intermediate overflow-counter check.
They are attribution/context only and are not replay dependencies. The previous
worker-7 fixed-reply packet is not repeated or restored.

## Observations

All addresses are linked ELF virtual addresses. `measurements.json` preserves
complete disassemblies and hashes for the four FDEs actually interpreted:

| Entry | End, exclusive | Role |
| --- | --- | --- |
| `0x5b3e0b0` | `0x5b3e2f9` | three-part writer |
| `0x5b3e300` | `0x5b3e46a` | three-part size counter |
| `0x5822910` | `0x5822b90` | scalar writer (actual FDE end checked in records) |
| `0x5822b90` | `0x5822c44` | scalar size counter |

The JSON, rather than a guessed adjacent address, is authoritative for each FDE
end. Fresh direct-call witnesses bind the greeting writer at `0x5820793` to
`0x5b3e0b0` and the corresponding size pass at `0x58203ad` to `0x5b3e300`.
The ELF dynamic relocation at `0x64df508` is checked to name `memcpy`.
These direct edges support greeting-payload ownership; the containing greeting
functions are not fully interpreted here.

For each of three native records at stride `0x810`, the writer emits the words
at `+0x800` and `+0x808`, then the 2048 bytes at `+0`. The primitive emits a
compact byte through 250, otherwise marker 251/252/253 followed by 2/4/8
little-endian bytes. The packet does not claim new discovery of this ordering.
The differential now compares every resulting byte, including distinct patterns
in all three parts and preserved existing prefixes. Exact-capacity output has
an eight-byte unchanged tail canary.

Sizing increments each scalar's marker before its expanded payload. Each fixed
block adds 2048 only if that addition fits. On overflow, prior increments remain:
there is no rollback. For example, two compact scalar fields followed by the
first block leave `initial + 2` when the block cannot fit. With expanded scalars,
a marker can remain charged even if its scalar payload increment fails. The
same rules hold after the second and third parts; the replay selects boundaries
at every scalar marker, scalar payload, and fixed-block increment.

## Independent Rust and comparisons

`model.rs` independently implements `encode` over exactly three typed parts and
`measure` with checked, sequential increments. It uses only Rust's standard
library and is compiled with `rustc --edition=2021 -C opt-level=2`; no Cargo graph
or external crate is needed. The safe model represents the target's diverging
overflow call as `Err(())`, exposing the retained count for comparison. This is
an explicit API adaptation, not a recovered native Rust type or unwind ABI.

`replay.py` authenticates the entire target, pins the exact four function bodies,
two caller instructions, memcpy binding, and three local interpreter source
files. It uses no changing catalogue or whole byte-window registry as input.
The 124 vectors produce 48 successful size returns and 76 overflow stops; all
124 also compare successful exact-capacity serialization byte-for-byte with
Rust. They exercise 250/251, 65535/65536, 2^32-1/2^32, u64::MAX and mixed fields,
plus nonempty append prefixes. Every comparison is mandatory.

Six separate insufficient-capacity controls stop at the actual reserve call,
at each fixed block with zero or 2047 spare bytes. They check the retained
length before growth; no allocator-success behavior is fabricated. Eight
in-memory code corruptions change copy lengths, part offsets, size increments
or scalar thresholds; every control must produce a mismatch or invariant
failure. Original target bytes remain immutable. The controls are retained in
JSON. Wire hashes keep results concise; the replay compares full bytes before
hashing. No operand normalization or compiled-byte equality is claimed.

## Reproduce

From a repository root containing the authenticated artifact and the three
pinned `tools/` files, with local rustc, Python and Capstone installed:

```sh
python3 -B research/work-items/RE-001-i11360-w12n7-three-part-boundaries/replay.py
(cd research/work-items/RE-001-i11360-w12n7-three-part-boundaries && sha256sum -c MANIFEST.sha256)
```

The default replay needs no arguments, checks saved results, and uses a temporary
Rust executable under this packet that is removed on completion. `--record`
explicitly regenerates measurements. No historical Git objects or original
absolute paths are required. `isolation.log` records a second replay under an
isolated absolute root containing only this packet's replay inputs, the three
pinned Python sources, and a copy of the target ELF. Both absolute paths run all
controls. The temporary isolation tree is removed after validation.

## Evidence and limits

Change types: non-ui.

Test results: `offline.log` is the paired Rust/interpreter result;
`regression.log` contains the two focused existing regression suites;
`environment.log` records the successful baseline `make doctor verify`;
`reproduce.log` records `make reproduce`. `isolation.log` records relocation
validation. Manifest and whitespace checks are performed before commit.

Proof of change: complete independent typed encoding/counting functions now have
actual interpreted child-helper comparisons and counter-overflow controls for
this three-part payload. The earlier compiler harnesses used helper stand-ins.

Runtime logs: these are offline reconstructed-code and static-interpreter logs.
The captured ELF is only read as data. No networking, captured execution,
authentication, key material, signing, or cryptographic operations occur.

The interpreter supplies only byte-copy semantics for imported memcpy, stops
before the overflow panic implementation, and stops before reserve. It executes
the scalar helpers themselves. Native allocator, unwind, malformed native
object geometry, arbitrary error union payloads, and impossible scalar-helper
error returns are outside the claim. Rust's allocations are ordinary host Vec
allocations. No decoder, whole greeting, socket framing, post-greeting request,
protocol compatibility, or whole-node equivalence is established. Field names
and meanings remain unknown; synthetic pattern bytes are not real state.

Next: bind the corresponding complex-reply reader to the same three-part
layout, with truncation and budget controls, before integrating this payload
into a complete connection sequence.

Final repository validation: `make verify` passed with the new packet staged.
`make catalogue-check` failed with `Stale catalogue:
research/catalogue/byte-coverage.json; run make catalogue` (combined make exit
2). See `validation.log`. Neither that shared generated file nor any catalogue
input was changed. No catalogue regeneration or full-suite success is claimed.
Four focused regression tests, both replay locations, `make reproduce`, packet
manifest verification and staged whitespace checking passed.
