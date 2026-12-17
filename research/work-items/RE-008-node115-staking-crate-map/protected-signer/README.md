# RE-008 protected validator signer changes

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Parent staking reconstruction `d26dde539b61f9a60adc28c5dc8cfd953f724f94`.

## Decision in ChangeProfile

The validated candidate reaches the signer guard only when its signer differs
from the current signer. For an acting address outside the selected chain's
protected set, the guard permits the change. For a protected actor, it rejects
when either of these conditions holds:

- Another protected owner has an active validator profile whose **current
  signer** belongs to state set `+0x180`.
- A retirement-map record has a **value owner** in the selected protected set
  that differs from the actor. This includes a validator that has already
  unregistered. The retired signer key and the history sequence number do
  not participate in this test.

Rejection yields native tag `0x155` before the profile update, retirement or
later signer/IP cooldown errors. Primitive profile or active-map conflicts
can still reject earlier. Keeping the current signer skips this guard.

## Static evidence

All addresses are linked ELF virtual addresses. The validator authenticates
the input and decodes from actual FDE starts. The [native report](native.tsv)
retains the complete extent hash for each of five FDEs, selected instruction
bytes, resolved call slots, and ten rejected one-byte changes.

| Native path | Observation |
| --- | --- |
| `0x3c3d480` caller | The previous signer comes from the profile's `+0x3c` and `+0x4c`. `0x3c3e884` invokes profile validation and checks for `0x1a2`. The next equality test compares all 20 signer bytes. The changed case passes the acting validator key through `0x64e7f00` at `0x3c3e959`. A false result branches to the tag write at `0x3c3f087`. |
| `0x3c377b0..0x3c37ad7` | Raw chain tag 3 uses its own lazy cell. Other tags reach the chain selector. A missing actor in the selected key set returns true. A hit initializes two iterators. A result from either search described below returns false. |
| `0x3d3b020..0x3d3b22e` | Iterate the protected keys. Resolve each through slot `0x64e4f48`. Skip absent profiles and check the returned 20-byte signer against `+0x180` by unsigned bytewise comparison. A found signer reaches a second full comparison of the protected owner against the actor. A different owner produces the first blocking result. |
| `0x3c3f5a0..0x3c3f77d` | The lookup selects state `+0xd0` in tree or ring form. Its success payload copies 16 bytes from profile `+0x3c` and four bytes from `+0x4c`, and returns tag `0x1a2`. |
| `0x37c1f00..0x37c20ea` | The second search iterates state `+0x1e8` through both map representations. The ring advances by `0x38` and yields its value at row `+0x18`. The common path loads 20 bytes at value `+8`, searches the protected set, and compares a match with the actor. A different owner returns a present result. |
| `0x3c36ba0` writer | Both successful signer changes and unregistrations enter this previously reconstructed writer. It inserts the former signer in `+0x180` and records the validator as its owner in `+0x1e8`. The new lifecycle writes preserve these two relationships. [Writer evidence](../../RE-010-node115-validator-unregister-source/README.md) |

The chain-selected set, the currently jailed signers and full retirement
owners are input projections. Historical key-only data continues to block
direct signer reuse. To evaluate ownership in a reconstructed historical
state, its retirement owners must be supplied. The tests use synthetic
20-byte addresses that differ only in their final byte. Retirement timestamps,
pruning, automatic loading of each chain's protected keys and cross-component
jail snapshot hydration remain open.

## Reproduce

```sh
python3 -B research/work-items/RE-008-node115-staking-crate-map/protected-signer/verify.py
cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-staking/Cargo.toml
cargo +1.95.0 test --offline --locked --release --manifest-path src/hl-node/Cargo.toml
```

The [offline log](checks.log) records the four failing baseline cases and the
fixed runs. To reproduce the baseline, extract `src` at the parent commit and
copy the exact new `protected_signer.rs` test into its staking test directory.
Append only the three new public fields (`protected_validators`,
`jailed_signers`, `retired_signer_owners`) to the old state declaration, so
the same fixture can supply its inputs. The baseline method bodies remain
the parent's original source. All four assertions then fail. Two cases accept
a change, one returns the later cooldown tag, and one discards the retirement
owner. The fixed cases also compare the full modeled state after rejection.

The target was read as data. This packet establishes a bounded logical decision.
Native allocator behavior, live validator execution and whole-node equivalence
remain unverified.
