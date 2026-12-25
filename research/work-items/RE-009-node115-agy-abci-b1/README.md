# RE-009 · Node #115 ABCI Batch 1: Vote-Tracker Prune (4 Copies, 10,476 B)

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and clean-room Rust 1.95.0 reconstruction only. No captured
executable ran. No gate change.

## Matched Windows (4 First-Party ABCI FDEs, 10,476 B)

| Window ID | Start VA | End VA | Size | Fixed Equal | Non-Reloc Diffs |
| --- | --- | --- | ---: | ---: | ---: |
| `node115-agy-abci-vote-tracker-prune-5376540` | `0x5376540` | `0x5376f7b` | 2,619 B | 2,479/2,479 | 0 |
| `node115-agy-abci-vote-tracker-prune-5376f80` | `0x5376f80` | `0x53779bb` | 2,619 B | 2,479/2,479 | 0 |
| `node115-agy-abci-vote-tracker-prune-28ac490` | `0x28ac490` | `0x28acecb` | 2,619 B | 2,479/2,479 | 0 |
| `node115-agy-abci-vote-tracker-prune-28aced0` | `0x28aced0` | `0x28ad90b` | 2,619 B | 2,479/2,479 | 0 |

## Semantics

All four FDEs are monomorphizations of the bridge/ABCI vote-tracker prune
method:

1. Splits `tracker.votes` (`L1Map<u64, Votes>`) at `&cutoff` via `split_off`,
   keeping entries `>= cutoff` in `tracker.votes` and iterating removed entries
   `< cutoff` in ascending height order.
2. Pre-allocates `Vec<u64>::with_capacity(removed.len())`.
3. For each removed `(height, votes)`, checks whether `votes.agreed` is `Ok(claim)`,
   collects the voter addresses of `votes.by_claim.get(claim)` into a `BTreeSet<Address>`,
   and evaluates the missing-validator threshold (`tracker.second_fraction != 0.0`,
   non-empty validator set, `(second_fraction >= 1.0 - missing.len() / n).then_some(missing)`),
   dropping the temporary `Option<Vec<Address>>`.
4. Pushes `height` onto the returned `Vec<u64>`.

## Reproduce

```sh
p=research/work-items/RE-009-node115-agy-abci-b1
python3 -B "$p/verify.py" --rebuild --check
CARGO_HOME=/tmp/empty-cargo-home cargo +1.95.0 test --release --offline --locked --manifest-path "$p/crate/Cargo.toml"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests/test_agy_abci_b1_115.py
```

## Limits

- Relocation destinations (35 per copy) are bound and verified against `#115`
  (`.text`, `.rodata` float/SIMD constants, `.rela.dyn` GOT slots, PLT `_Unwind_Resume`),
  not predicted independently.
- Unwind LSDA/CFI tables are not compared; only complete `.eh_frame` FDE extents
  are enforced.
- All Rust crate/symbol/field names are independently chosen.
