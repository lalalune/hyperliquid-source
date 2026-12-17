# RE-007 (#3925) batch 1: sub-account label and address, vault equity and follower lockup

- Component `vaults`. Target Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Base revision `9d2d563b3`. rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks, ThinLTO,
  256 codegen units (3 for `vault_equity`, see below), `#![forbid(unsafe_code)]`. External crates: `chrono` 0.4.38,
  `tiny-keccak` 2.0.2 and `tikv-jemallocator` 0.6.0 (the global allocator).

## Question and result

Does independently authored Rust reproduce these complete FDEs?

| FDE | Function (inferred name) | Bytes | Outside relocations | Raw equal |
| --- | --- | --- | --- | --- |
| `[0x366aca0, 0x366af57)` | `SubAccountTracker::new_sub_account_user` | 695 | 647/647 | 648 |
| `[0x366b350, 0x366b4f9)` | `SubAccountTracker::validate_name` | 425 | 385/385 | 385 |
| `[0x44aad40, 0x44ab017)` | `Vault::equity` | 727 | 695/695 | 695 |
| `[0x44acdc0, 0x44ad02c)` | `Vault::lockup_until` | 620 | 596/596 | 597 |

Yes, relocation-qualified: 2,467 bytes. The component `identity` gate stays false.

## Observations

`validate_name`:

- Lengths outside 1..=16 bytes write tag `0xe8`. A lowercase match with an existing label writes `0xe6`.
  Otherwise the tag is `0x1a2`.
- The scan advances 64 bytes per record and stops at the first match.
- The function does not return its result pointer in RAX. rustc emits this only when the function is
  private to its crate; an exported or address-taken copy has an extra register move.
- The append at `0x366aaf7..0x366ab20` fills the 64-byte record: name at +0x00, the derived address at
  +0x18 and the 20-byte `[r14]` master argument at +0x2c. `0x366a9b8..0x366a9cb` loads that tail.

`new_sub_account_user`:

- The address is the first 20 bytes of Keccak-256 over an ABI encoding of four values: the string
  `createSubAccount` (`.rodata` `0x450960`), the master address, the number of existing sub-accounts
  (zero when the master is unknown) and the time in milliseconds, clamped at zero.
- `0x44e8140` takes the values at +0x00, +0x20, +0x18 and +0x38. rustc 1.95.0 gives a flat
  `(String, [u8; 20], usize, u64)` tuple exactly these offsets. A nested struct places one store in a
  different order and does not match.

`equity`:

- The result is the amount (`0x44a9430`) of the address at vault +0x8c. When the tag at +0x00 is 2, each
  child address in the B-tree set at +0x08 adds its own amount, saturating. An overflow is reported
  with location `l1/src/qtys/mod.rs:834:1`.
- The same Rust gives 679 bytes with 1 or 2 codegen units, 727 (a match) with 3, and 709 with 4, 5, 6 or
  256. The only non-padding change between 709 and 727 is where one small block of std's B-tree iterator
  goes. Three was chosen because it matches. It does not show how the original crate was partitioned.

`lockup_until`:

- The follower map at vault +0x50 is either a sorted deque or a B-tree. The lockup seconds are the `f64`
  at +0x78, and the follower's start time is the 12 bytes at +0x24.
- An unknown user yields the Unix epoch. The addition saturates at chrono's `NaiveDateTime::MAX`
  (`.rodata` `0x4679d0`: day 365 of year 262142, 23:59:59.999999999).

Every masked operand was compared with its target destination:

| Operand | Reconstruction | Target |
| --- | --- | --- |
| `0x366b38a`, `0x366b3d9`, `0x366b403` | `str::to_lowercase` GOT | slot `0x64df650` to `0x141cc40` |
| `0x366b395` | map lookup stub | `0x4716880` |
| `0x366b448` | `bcmp` GOT | slot `0x64df9f8`, `bcmp@GLIBC_2.2.5` |
| `0x366b45f`, `0x366b483`, `0x366b4a9`, `0x366b4ed` | `_rjem_sdallocx` GOT | slot `0x64df4a0` to `0x635de30` |
| `0x366b4f5` | `_Unwind_Resume` | PLT `0x63f0a50` |
| `0x366acbe` | map lookup stub | `0x4716880` |
| `0x366acd6`, `0x366af1a` | `_rjem_malloc` GOT | slot `0x64df480` to `0x6355830` |
| `0x366ace6` | tag literal | `.rodata` `0x450960`, `createSubAccount` |
| `0x366ade5` | ABI encoder stub | `0x44e8140` |
| `0x366ae8b`, `0x366aebc` | `Keccak::update`, `Keccak::finalize` GOT | slots `0x64e0148`, `0x64e0150` to `0x5cda910`, `0x5cdad40` |
| `0x366aea9` | `memcpy` GOT | slot `0x64df508`, `memcpy@GLIBC_2.14` |
| `0x366aee5`, `0x366af4b` | `_rjem_sdallocx` GOT | slot `0x64df4a0` to `0x635de30` |
| `0x366af33` | `raw_vec::handle_error` GOT | slot `0x64df498` to `0x141e264` |
| `0x366af53` | `_Unwind_Resume` | PLT `0x63f0a50` |
| `0x44ace09` | `memcmp` GOT | slot `0x64dfb50`, `memcmp@GLIBC_2.2.5` |
| `0x44aceb3` | `VecDeque::binary_search_by` | `0x45578e0` |
| `0x44aad5f`, `0x44aaf63` | vault amount stub | `0x44a9430` |
| `0x44aafcd` | caller location | `0x648b9c0`: `l1/src/qtys/mod.rs:834:1` in the target, the harness file in the rebuild |
| `0x44aafd3` | overflow report stub, separate crate | slot `0x64e4ea8` to `0x4524e40` |
| `0x44aaffc`, `0x44ab00b` | std `navigate.rs` locations 534:47 and 161:36 | `0x646ebd8`, `0x646aa60`, same file, line and column |
| `0x44ab002`, `0x44ab011` | `Option::unwrap_failed` GOT | slot `0x64df830` to `0x1680c10` |
| `0x44acf1a` | seconds-to-`Duration` stub, separate crate | slot `0x64e0f70` to `0x15ed960` |
| `0x44acf77` | `NaiveTime::overflowing_add_signed` GOT | slot `0x64e0f78` to `0x162a9a0` |
| `0x44acfe3` | `NaiveDate::add_days` GOT | slot `0x64e0aa0` to `0x16290d0` |
| `0x44ad006` | `NaiveDateTime::MAX` | `.rodata` `0x4679d0` |

## Inferences and limits

Type, field and method names are inferred. The map lookup, the ABI encoder,
the vault amount, the overflow report and the seconds-to-`Duration` helper are stubs; their bodies are not compared.
The identity of `0x635de30` with `sdallocx` comes from earlier allocator packets. No captured binary was run.

The [closure packet](../RE-007-node115-vaults-closure/README.md) lists 20 FDEs. Two lookups were already
registered, so 14 FDEs (29,827 B) remain unmatched after these. Candidates tried in this session and
**not** registered, because they still differ outside relocations:

| FDE | Closest candidate | Remaining difference |
| --- | --- | --- |
| `0x14ca350` (148 B) | 149 B | one surplus trailing `ret` |
| `0x366b0d0` (640 B) | 644 B | one missing payload store, one duplicated resume call |
| `0x44a9430` (895 B) | 895 B | a frame 16 bytes smaller, one missing dead spill and one result-tag test |
| `0x44ab020` (1,147 B) | 1,144 B | the final `f64` clamp to the `i64` range, and register choice |

For `0x366b0d0`, the split landing pads appear only when the 100-byte length check lives in another
module and is inlined at ThinLTO time.

## Replay

```bash
p=research/work-items/RE-007-node115-vaults-identity-batch-1
cargo +1.95.0 fetch --locked --manifest-path "$p/harness/Cargo.toml"   # only if crates are not cached
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_vaults_i3925_identity_batch1_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The tests flip a non-relocation byte, shift the FDE start and load the window through
`tools/byte_progress.py`. Output is in [offline.log](offline.log).
