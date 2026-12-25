# RE-010-i3924-action-dispatch-wave2

Clean-room `#![forbid(unsafe_code)]` Rust reconstruction and deterministic ELF
relocation verification for Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
`action-dispatch` (`#3924`) Wave 2.

## Covered Node `#115` `.eh_frame` FDE

| ID | VA Range | Size | Raw-Equal | Relocs | Non-Reloc Diffs | Reconstructed Function |
|---|---|---:|---:|---:|---:|---|
| `node115-i3924-outcome-find-active-venue-420e150` | `0x420e150..0x420e465` | `789 B` | `766 B` (`97.1%`) | `6` | `0` | `OutcomeTracker::find_active_venue` |

## Reconstructed Semantics

- Searches `OutcomeTracker.deployers` (`L1Map<Addr, Deployer>` at offset `+0x140`;
  `Small(VecDeque<(Addr, Deployer)>)` / `Large(BTreeMap<Addr, Deployer>)`, row stride `0x68 = 104 B`,
  `Deployer` = `80 B` with `name: String` at `+0x0` and `status: VenueStatus` at `+0x4c`) for the first
  entry matching `d.name == name`.
- Checks `d.status == VenueStatus::Active` (`1`); if missing or not `Active`, returns
  `Err(L1Error::CustomStr("invalid venue"))` (`0x191`, `"invalid venue"` at `0x7c8acc`).
- Uses `Option::ok_or(L1Error::CustomStr("invalid venue"))`, dropping the eagerly constructed
  `L1Error` via `drop_in_place<L1Error>` (`0x42320d0`) on `Ok`, and invokes out-of-line
  `<BTreeMap::Iter<Addr, Deployer> as Iterator>::next` (`0x37c4200`) on the `Large` path.

## Verification

- Pure `#![forbid(unsafe_code)]` Rust across both `harness/ext_types.rs` and `harness/find_active_venue.rs`
  (zero `unsafe`, zero external crates).
- Relocation masks are extracted strictly from the rebuilt ELF `SHT_RELA` sections without peeking at
  target `.text`.
- Deterministic double-build check, exact `.eh_frame` FDE extent check, 3 Rust unit tests, and 4 source
  negative controls (`status_pending_instead_of_active`, `wrong_error_string_len`, `wrong_map_offset_148`,
  `ok_or_else_instead_of_ok_or`) all pass via `python3 verify.py`.
