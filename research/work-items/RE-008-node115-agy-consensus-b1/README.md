# RE-008 · #3926 · Consensus Batch 1 (Next-Block Validation, Summary JSON Stringifier, Bounded RPC Insert)

- **Component:** `consensus` (GitHub Issue #3926)
- **Target binary:** Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (read as data only; never executed).
- **Method:** Independently authored MIT Rust compiled offline with `rustc +1.95.0` ThinLTO (`-Copt-level=3 -Coverflow-checks=yes`) on Linux x86-64.

## Matched Functions (+1,101 B, 3 FDEs, 0 non-relocation diffs)

| Target FDE | Size | Raw-equal | Fixed bytes | Relocs | Role |
|---|---:|---:|---:|---:|---|
| `0x4fae100..0x4fae2e6` | 486 B | 450 B | 446 / 446 | 10 | Next-block validation (`check_block`, `Qc::validate`, parent digest check, `LazyLock`-guarded payload digest check, saturating next-round check) |
| `0x57e8870..0x57e896d` | 253 B | 210 B | 201 / 201 | 13 | Block summary abbreviated-JSON `ToString::to_string` wrapper (`0x4e2bbb0` -> `0x4ec7a00` -> `<Value as Display>::fmt`) |
| `0x4fbb4c0..0x4fbb62a` | 362 B | 311 B | 306 / 306 | 14 | Bounded profiled-mutex RPC store insert (`len < 1_000_000`, `parking_lot::Mutex` + `rpc_store::timed`, `0x4ef8240`) |

## Limits & Stand-Ins

- Helper callees (`check_block`, `Qc::validate`, `digest`, `get_summary`, `to_abbrev_json`, `fmt_val`, `Inner::insert`, `sample`) and layout-only payload structs (`Summary`, `JsonVal`, `Inner`) are clean-room stand-ins bound by verified `#115` relocation destination addresses and `.rela.dyn` GOT addends.
- No component gate change (`identity` remains `false`).

## Reproduce

```bash
python3 -B research/work-items/RE-008-node115-agy-consensus-b1/verify.py --rebuild --check
(cd research/work-items/RE-008-node115-agy-consensus-b1 && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_agy_consensus_b1_115 -v
```
