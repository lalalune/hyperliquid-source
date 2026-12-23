# RE-011 #3922: EvmRpcConfig file writer and its rmp helpers (partial)

Target: node #115 `hl-node`, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

Three windows, 2,087 B, equal to node #115 outside relocation fields (`match.py`, census.json). They are registered under component foundation, the owner that RE-001-node115-function-owners/owners.tsv.gz gives all three (rule callers-first-party); the caller chain comes from evm_rpc/src/expensive_call_limiter.rs (load_or_default 0x16e5710).

| Node | Bytes | Function (rebuilt) | Owner |
| --- | ---: | --- | --- |
| 0x1740650 | 704 | `base::u::write_to_file::<EvmRpcConfig>` | first-party node115-base generic, instantiated in the evm_rpc crate |
| 0x16f03e0 | 1105 | `rmp::encode::str::write_str` (FallibleWriter of rmp-serde) | rmp 0.8.14, vendored-crates |
| 0x16f0110 | 278 | `rmp::encode::write_marker` | rmp 0.8.14, vendored-crates |

Not matched: `0x175ef30` (542 B) `rmp_serde::encode::write_named::<FallibleWriter, EvmRpcConfig>`. The closest
build (evm_rpc crate at 6 units) gives 549 B; at 5 units it is 393 B because the FixMap marker write stays out of
line. In both, the f64 field is loaded before the struct_map key check and spilled across `write_str`, where #115
loads it after the check. It is not registered.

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
- `harness/Cargo.toml`: `[profile.release.package.evm_rpc] codegen-units = 5`.

## Inference and limits

- The split into an `evm_rpc` crate and its unit count are build devices that reproduce the inlining of the node;
  they are not claims about the crate layout of the node beyond what the addresses show.
- The callee stand-ins (`create_parent_dir`, `write_bytes`, error closures) differ from the node; match.py reports
  them as callee-differs. Only the bodies of the three windows are claimed.
- Negative controls in offline.log: at 4 units write_marker is 267 B and write_named 408 B; at 6 units write_str is
  1130 B. Only 5 units gives all three.

## Reproduce

    cd harness && CARGO_TARGET_DIR=$T RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline
    cd .. && python3 match.py --generate $T/release/deps --packet .   (writes bodies.bin, census.json)
    python3 match.py --packet .                                       (checks the committed packet)

The full command log, with outputs, is offline.log.
