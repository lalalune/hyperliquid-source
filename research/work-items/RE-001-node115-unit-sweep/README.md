# RE-001 #3929: node bodies that need another codegen-unit count or other feature pins

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. All addresses are ELF
virtual addresses. Static analysis only: nothing from the node is executed, no gate is requested.

## Question

Which complete functions of the node are produced by harness source alone once the harness is built with
the right number of codegen units and the right features of its locked dependencies?

[recipes.tsv](recipes.tsv) is the answer: one row per source function, with the harness, the unit count,
the symbol token, the FDEs compared here, and (`also`) FDEs with the same body that other packets already
register. The two harnesses in this directory were written for this packet from public crates:

- `h2-harness`: a hyper 0.14.29 HTTP/2 client and server. `h2` 0.3.26 `DynStreams<B>::recv_headers`
  (0x170d720, 0x2495eb0, 0x2497230, 4,985 bytes each). The same build also reproduces hyper's
  `Ponger::poll` 0x2e65fc0 and 0x2e83070, which `RE-002-node115-h2-ponger` already registers.
- `web-harness`: an axum 0.6.20 server with a tagged JSON request. serde_json's
  `deserialize_identifier` (0x1f9d300, 422 bytes).

## Dependency finding

`recv_headers` is only reproduced with indexmap 2.7.1 (`serde`) over hashbrown 0.15.2 with its default
features (`default-hasher`, `inline-more`) plus `serde` and `raw-entry`. indexmap itself turns hashbrown's
default features off; without them `IndexMap::hash` stays a separate 370-byte function and `entry` has 47
bytes instead of 598. So some other crate of the node enables those features. The remaining versions are
in the two Cargo.lock files; tracing 0.1.41 has its `log` feature and log 0.4.35 `max_level_off`.

## Reproduce

```
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-unit-sweep/h2-harness/Cargo.toml
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-unit-sweep/web-harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-unit-sweep/check.py --out work/unit-sweep
python3 -B -m unittest tests.test_residual_unit_sweep_115
```

rustc 1.95.0, opt-level 3, overflow checks, thin LTO, `CARGO_INCREMENTAL=0`. [units.sh](units.sh) sets the
unit count for the harness crates only and keeps the objects. [offline.log](offline.log) is a replay in a
new directory; it reproduced [bodies.bin](bodies.bin) and [records.json](records.json).

## Comparison

For every row the checker takes the whole rustc function section, masks the four-byte relocation fields,
and requires that the FDEs of the node with this size and these fixed bytes are exactly the listed ones.
Every byte outside the fields is equal. Each field is resolved in the node: one source symbol must have one
destination and each destination one symbol. References to different members of one tracing callsite
(offsets 0 and 16 of the 24-byte object) are reduced to the start of the object first and must then agree.
Panic locations (file, line, column) are compared and printed; they are equal for all rows whose node
constants are locations. Changed first, middle and last fixed bytes are rejected for every record.

## Limits

The masked fields are bound from #115 and do not predict link placement. The type parameters that the node
uses (the body type `B`, the visitor of `deserialize_identifier`) are not established: only the machine code
is equal. The unit count is a property of the harness that puts the needed helpers in one unit; it says
nothing about the count used for the node.
