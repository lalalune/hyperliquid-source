# RE-002 part vendored-crates-13: tokio spawn_blocking instance 0x2b3ccc0

- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read only; never executed.
- Issue: #11389 (part vendored-crates-p13).
- Result: 1 complete FDE that had no window, `0x2b3ccc0` (725 bytes, 641 raw-equal, 21 relocation fields masked),
  relocation-qualified, dependency `vendored-crates` (tokio 1.53.1 generic code, not first-party credit).

## What the window is

| start | bytes | raw-equal | symbol in the harness |
|---|---|---|---|
| `0x2b3ccc0` | 725 | 641 | `tokio::runtime::blocking::pool::spawn_blocking<F, R>` (inlined into `tokio::task::spawn_blocking`) |

Observations (offline.log):
- F is a 24-byte closure: an `Arc` at +0 and an `Option<Box<[u8]>>` at +8 (harness `n/src/kvs.rs`,
  `write_batch_8`), R is `Result<[u64; 8], String>`. Two independent builds at codegen-units 16 select the same body;
  every byte outside the 21 relocation fields equals node #115.
- The last differing byte of earlier builds was the argument of the `drop_in_place<io::Error>` call at +0x27a:
  the node passes a pointer (`lea rdi,[rsp+0x60]`, call 0x2ab0780), the harness passed the value (`mov`). Drop glue
  is a per-unit local copy, so LLVM promoted its argument when nothing in the unit took its address. Converting the
  `JoinError` through `io::Error` into `Box<dyn Error + Send + Sync>` in `write_batch_8` emits the io::Error vtable
  (which holds the drop) in the same unit, and the call then takes a pointer as in the node. The control build without
  that line (sb-4) selects nothing; all eight of its 725-byte instances have `mov` at +0x27a (offline.log).
  The conversion is a build device that places the vtable; it is not a claim about what the node's caller does.

Inferences, not proved: RE-001 owners.tsv lists this extent as `lead`, `component:node-runtime` by
`callers-first-party` (one caller, 0x2ae2c7e). The closure is first-party; the function body is tokio's, so the
window carries dependency `vendored-crates`. Which node function the closure belongs to (the node has a
`node/src/evm_kvs.rs` / `write_evm_kvs_batch` string set nearby) is not established, nor the real R type: any R of
the same size and drop shape gives the same body.

Not checked: relocation destinations are masked, not resolved. The census keeps only the extent in `packet.json` (`only`).

## Reproduction

```sh
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-tokio-spawn-blocking/census.py
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-tokio-spawn-blocking/census.py --build OUT
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-tokio-spawn-blocking/census.py --write OUT1 OUT2
python3 tools/run_tests.py --only tests/test_part_vendored_crates_13_tokio_spawn_blocking_115.py
```

The first command verifies the stored records against the capture. `--build` needs network access to crates.io
(cargo fetch) and an empty OUT directory.
