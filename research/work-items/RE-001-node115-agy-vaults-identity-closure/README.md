# RE-001 #3925 node #115: `vaults` 4/4 identity-gate closure

- **Target**: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed statically as data; never executed).
- **Component**: `vaults` (`gates`: `mapped: true`, `built: true`, `behavior: true`, **`identity: true`** -> **4/4**).
- **Summary**: Reconciles and independently audits all 6 identity pillars for the pinned 249-function first-party `vaults` denominator (`400,756 B`) post-`RE-001-node115-vaults-binary-inventory`, post-`RE-001-node115-agy-vaults-relocation-fields` (83/83 windows promoted to raw-equal), and post-`0x4e386d0` registration (`node115-vendored-rmp-write-sint-4e386d0`, the final previously open outgoing callee):

| Pillar | Result |
| --- | --- |
| 1. Denominator & scope | `249/249` pinned first-party `vaults` functions registered (`400,756 B`), `0` missing, `0` open in `RE-001-node115-vaults-binary-inventory/open.tsv` |
| 2. Code identity | `249/249` (`100.00%`) raw-equal (`400,756/400,756 B`, `0` relocation-only, `0` byte diffs), `249/249` exact `.eh_frame_hdr` FDE extents, `0` global code-window overlaps |
| 3. Call & GOT closure | `945/945` (`100.00%`) direct `.text` callees registered (incl. `0x4e386d0`), `71/71` (`100.00%`) `.got` `.text` targets registered (`74` `.got` slots total), `_Unwind_Resume@plt` (`0x63f0a50`) accounted |
| 4. Data & vtable closure | `657/657` (`100.00%`) distinct data references covered in `research/data-windows.json` (`.rodata` `454`, `.data.rel.ro` `197`, `.data` `6`), `0` uncovered; `2/2` `.text` slots in referenced `.data.rel.ro` vtable registered |
| 5. Unwind & exceptions | `249/249` (`100.00%`) first-party `vaults` windows and `4/4` (`100.00%`) `vaults`-tagged dependency windows verified `equal` |
| 6. Progress consistency | `research/progress.json` records `vaults` 4/4 (`identity: true`, `total_function_windows: 249`, `raw_equal_bodies: 249`, `normalized_only_bodies: 0`) |

## Artifacts

- `verify.py` — pure Python stdlib verifier (`elftools=None, capstone=None, numpy=None`) with `--check`, `--self-test` (8 fail-closed negative controls), and `--write`.
- `pinned_functions.tsv` — the 249 pinned first-party `vaults` functions (`400,756 B`).
- `dep_unwind_vas.txt` — the 4 `vaults`-tagged dependency window VAs (`0x21f9730`, `0x2263f50`, `0x3dda220`, `0x415d040`).
- `data_refs.tsv` — all 657 distinct data references with exact `#115` instruction displacement witnesses.
- `records.json` — machine-readable 6-pillar audit output.
- `MANIFEST.sha256` — SHA-256 checksums for every file in this packet.

## Reproduce

```sh
cd research/work-items/RE-001-node115-agy-vaults-identity-closure
sha256sum -c MANIFEST.sha256
python3 -B verify.py --self-test
```
