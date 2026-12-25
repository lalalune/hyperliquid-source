# RE-002-node115-fx-entry-pair: two std HashMap::entry bodies of node115-base (0x15543f0, 0x1554750)

Component: foundation (std code instantiated by node115-base), dependency rust-std. Filed under l1-shared part work
([#3914](https://github.com/lalalune/hyperliquid-source/issues/3914)) because both were on that part list by address
proximity; the callers are node115-base code, so the windows are registered as `foundation`.
Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The target was never executed.

Result: both complete `.eh_frame` FDEs are relocation-qualified equal to std 1.95.0 `HashMap::entry` (hashbrown
`rustc_entry`) built with rustc 1.95.0, ThinLTO, 16 codegen units, rustc-hash 2.1.0 and parking_lot 0.12.3
(`build.sh`, two identical builds). 1,656 of 1,684 bytes are raw-equal; the other 28 bytes are seven relocation
fields (GOT displacements and one `_Unwind_Resume` call), left zero in the stored bodies and not filled from #115.

| FDE | Bytes | Map | Bucket | reserve_rehash (GOT slot) | Only caller |
| --- | ---: | --- | ---: | --- | --- |
| `0x15543f0..0x155474d` | 861 | `FxHashMap<String, V>`, V 608 B | 632 B | `0x1559270` (`0x64e1120`) | `0x15ed481` in `0x15ed290` (`base/src/lu.rs` future) |
| `0x1554750..0x1554a87` | 823 | `FxHashMap<CodeLocation, V>`, V 64 B | 88 B | `0x155abb0` (`0x64e1128`) | `0x1509ff9` in `0x1509b70` (error-alert logger) |

## Observations (offline.log, census.py)

- The hash is rustc-hash 2.1.0 `FxHasher`: the inline constants are its `hash_bytes` seeds, `K = 0xf1357aea2e62a9c5`
  (`K*K`, `0xff*K` and `0xff*K*K` appear folded) and the final `rol 20` (2.1.0; 2.1.5 rotates by 26).
- 0x15543f0 compares keys as `String` (len at bucket +0x10, then `bcmp`), drops the passed key on the occupied path
  (`_rjem_sdallocx`) and uses the `String` capacity niche `0x8000000000000000` as the `Occupied` tag.
- 0x1554750 compares `CodeLocation { fln: &str, line: u32 }` (line at +0x10, len at +8, then `bcmp`). It is a twin
  of the already registered 0x1554dc0 (packet RE-002-node115-alert-entry, same caller 0x1509b70) with an 88-byte
  instead of an 80-byte stride (`imul rbx, rax, 0x58`).
- census.py checks for each window: complete FDE, symbol prefix, body digests, zeroed relocation fields, the
  masked comparison, the recorded direct call site, that one field reaches `bcmp` and one the GOT slot, and that the
  GOT slot `R_X86_64_RELATIVE` addend is the expected reserve_rehash (both already registered, packet
  RE-001-i3917-std-fxhash-reserve-rehash).

## Inferences and unknowns

- The value types are not recovered. `src/lib.rs` uses stand-ins of the right size and alignment (`Last`, 64 B with a
  `String`; `Task`, 608 B with a `String`); the entry body depends on the key, the hasher and the bucket size only.
- The probe reuses the RE-002-node115-alert-entry source (rlib + bin, tables in separate modules) and adds two tables.
- The callers 0x1509b70 and 0x15ed290 are not reconstructed here.

## Reproduce

    bash research/work-items/RE-002-node115-fx-entry-pair/build.sh OUT_A
    bash research/work-items/RE-002-node115-fx-entry-pair/build.sh OUT_B
    python3 research/work-items/RE-002-node115-fx-entry-pair/census.py --write OUT_A OUT_B
    python3 research/work-items/RE-002-node115-fx-entry-pair/census.py
