# RE-011 #3922: EvmRpcConfig file writer, its rmp-serde encoder and rmp helpers

Target: node #115 `hl-node`, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

Four windows, 2,629 B, equal to node #115 outside relocation fields (`match.py`, census.json; 2,456 B raw-equal,
every relocation follows to the same target destination, no callee or data differs inside the encoder). The first
three are registered under component foundation, the owner that RE-001-node115-function-owners/owners.tsv.gz gives
them (rule callers-first-party); the caller chain comes from evm_rpc/src/expensive_call_limiter.rs (load_or_default
0x16e5710). The encoder instance `0x175ef30` is registered under evm-rpc with dependency vendored-crates: its code is
the generic rmp-serde `write_named` with the evm_rpc `EvmRpcConfig` derive inlined.

| Node | Bytes | Function (rebuilt) | Owner |
| --- | ---: | --- | --- |
| 0x1740650 | 704 | `base::u::write_to_file::<EvmRpcConfig>` | first-party node115-base generic, instantiated in the evm_rpc crate |
| 0x16f03e0 | 1105 | `rmp::encode::str::write_str` (FallibleWriter of rmp-serde) | rmp 0.8.14, vendored-crates |
| 0x16f0110 | 278 | `rmp::encode::write_marker` | rmp 0.8.14, vendored-crates |
| 0x175ef30 | 542 | `rmp_serde::encode::write_named::<FallibleWriter, EvmRpcConfig>` | rmp-serde 1.3.0 over the evm_rpc type, vendored-crates; component evm-rpc |

The same build also gives `write_f64` 0x16f0230 (417 B) and `write_uint` 0x16f0840 (1,744 B) with 0 differing
normalized instruction lines; both extents are already registered by other packets and are not registered here.

### What closed 0x175ef30 (added 2026-12-24)

The earlier build gave 549 B: the f64 value was loaded before the `is_named` key check and spilled across
`write_str`, where #115 loads it after the key write. Two source facts give the node body (offline.log):

1. The two time limits are a newtype `Duration(f64)` with `derive(Serialize)` and a hand-written `Deserialize`
   that rejects non-finite or negative values with "invalid Duration". This is the reader at 0x17059e0 that
   RE-002-i3929-elf-json-locations/probe.rs matches; the defaults stay the f64 values 0.15 and 5.0.
2. `Duration` is defined in a module of its own (`harness/evm_rpc/src/lib.rs`, `mod duration`), and the evm_rpc
   crate builds at 6 codegen units.

Controls in offline.log (`variant.py`): plain f64 fields at 6 units give 549 B (and `write_str` 1,130 B); `Duration`
inside `expensive_call_limiter` gives 549 B; with `Duration` in its own module, 5 and 4 units give 408 B.

Inference, not proven: with plain f64 fields (or the newtype in the same unit) LLVM ArgumentPromotion turns
`serialize_field::<f64>(&f64)` into a by-value argument before it is inlined, which moves the load above the key
check. With the newtype `Serialize` in another codegen unit it is inlined only after the ThinLTO import, and no
promotion happens. This was read from an `-C llvm-args=-print-after-all` diagnostic build, not committed. The
module name and path of `Duration` in the node are unknown.

## Observations (from the binary)

- `0x1740650` returns early for the path `/dev/null` (9-byte compare), takes `Path::extension` (Components::next_back
  via GOT) and compares it with `rmp` through `OsStr::eq_ignore_ascii_case` (0x159fca0). The rmp branch builds an
  empty Vec and calls `0x175ef30`; the other branch allocates 128 bytes and a `PrettyFormatter` with an indent of
  length 2, then calls the pretty serializer 0x175cc70 (already registered). Errors go to two closures (0x1740910,
  0x17409d0, both registered copies). It then calls 0x15020f0 (parent directory preparation) and 0x15024a0 (the
  write, which takes the caller Location in rcx) through the GOT.
- `0x175ef30` writes the FixMap marker 0x84 inline through a fallible Vec reserve (finish_grow 0x16e0be0; error
  value 0x2600000003, io::ErrorKind::OutOfMemory) and calls `write_str` four times with the field names at
  0x480e73 (30, 25, 29 and 19 bytes), `0x16f0840` (registered) for the two u64 fields and `0x16f0230` (registered
  write_f64) for the two f64 fields. This is `rmp_serde::to_vec_named` (FallibleWriter) over a 4-field struct.
- The four other `write_to_file` instances of the node (740 B: 0x26a4e10, 0x50dd6e0, 0x50df110 and the placed
  0x422f030) call the serializer out of line. This build reproduces that body too (0 differing normalized
  instruction lines against 0x50dd6e0, checked by hand); those extents are already registered and are not
  registered again here.

## Source

`base/` and `harness/` start from the harness of RE-001-node115-foundation-tracker-load-or-default (PR 18038,
open when this was written). Changes:

- `base/src/u.rs`: `write_to_file` is a model of the node writer (`/dev/null` skip, `rmp_serde::to_vec_named`
  for `.rmp`, `serde_json::to_vec_pretty` otherwise, then `boundary::create_parent_dir` and
  `boundary::write_bytes`, which are call-boundary stand-ins in `base/src/boundary.rs`).
- `harness/evm_rpc/`: `EvmRpcConfig` and its tracker moved into a separate `evm_rpc` rlib. In the node this
  instance sits in the address range of the evm_rpc crate, and the four 740 B instances belong to other crates.
- `harness/Cargo.toml`: `[profile.release.package.evm_rpc] codegen-units = 6`.
- `harness/evm_rpc/src/lib.rs`: `mod duration` with the `Duration(f64)` newtype for the two time limits.

## Inference and limits

- The split into an `evm_rpc` crate and its unit count are build devices that reproduce the inlining of the node;
  they are not claims about the crate layout of the node beyond what the addresses show.
- The callee stand-ins (`create_parent_dir`, `write_bytes`, error closures) differ from the node; match.py reports
  them as callee-differs. Only the bodies of the three windows are claimed.
- Negative controls: see the section on 0x175ef30 above. The earlier version of this packet used 5 units and plain
  f64 fields.

## Reproduce

    cd harness && CARGO_TARGET_DIR=$T RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline
    cd .. && python3 match.py --generate $T/release/deps --packet .   (writes bodies.bin, census.json)
    python3 match.py --packet .                                       (checks the committed packet)

The full command log, with outputs, is offline.log.
