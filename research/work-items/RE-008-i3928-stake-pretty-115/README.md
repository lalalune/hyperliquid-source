# RE-008 · #3928 · Stake pretty JSON and high-address staking inventory

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice C, ELF virtual addresses. The mapped inventory lists 0x4225c80
as an uncompared lead between registered staking windows. On the
`affe9dfab1` base no shard compared this extent.

## Observations

Within the FDE starting at 0x4625830, the call at 0x4625c1d passes
the value in RDI and a writer in RSI. The callee spans
0x4225c80..0x4225ebd. It writes an opening brace, passes the one-byte
keys at 0x7c8770 and 0x7c842e to 0x46505b0 at 0x4225ce6 and
0x4225d14 and passes pointers to the words at +0 and +8. It propagates
errors and uses the indent depth at +24 and a flag at +32 before the
closing brace. These keys, order and offsets agree with the
[Stake MessagePack writers](../RE-008-i3928-stake-writers-115/).
Stake, effective and target are inferred names. The unspecialized
caller and shared serializer are outside the comparison.

The initial rlib probe produced 498 bytes with a separate
invalid_raw_value call. A staticlib with ThinLTO inlines the error
construction and yields 573 bytes. Only the original unlinked ELF
member's `.text.pretty` is compared. The 14 four-byte RELA fields
have zero placeholders and addend -4. The verifier checks a bijection
between ten symbols and ten destinations, with no jump tables.

- Six PLT32 calls resolve to SerializeMap::serialize_entry and RawVec reserve.
- Four GOTPCREL fields select memcpy (GLOB_DAT), serde_json Error::syntax
  and the addition and subtraction overflow paths (RELATIVE).
- Four PC32 fields select the two keys and the two panic Locations.
  Each Location has a further absolute path relocation in the object
  and a RELATIVE pointer in the target. The build uses rustc path
  remapping for the vendored serde_json directory. The verifier checks
  the complete filename including terminator, length, line (2022 or
  2032) and column (9). No addresses are supplied to the compiler.

## Slice C reconciliation

[slice.py](slice.py) checks the saved [inventory](../RE-008-node115-staking-mapped-inventory/inventory.tsv)
against actual FDE ends and joins the live index and all its shards
by both endpoints. It counts every component once per distinct span,
excluding extent mismatches. Replaying on a later registry can change
the counts. At this revision 271 of 287 leads at or above 0x4000000
have a registered span. Seven of the fourteen writers in this and the
MessagePack packet are in that inventory. Seven others fall outside
it. The inventory therefore cannot serve as a complete denominator.

The [offline log](offline.log) lists 16 residual leads (108,038 bytes).
Two illustrate why the original proximity and direct-call tests are
insufficient for ownership.

- 0x41f9822 calls through 0x64e8d10 to 0x4224130. The latter calls
  through 0x64e8d08 at 0x4224150 to the [active signer builder](../../../src/node115-staking/src/snapshot.rs)
  at 0x4224b30. The reward guard at 0x422c320 uses that same slot.
  These indirect calls are outside an E8-only scan. The next step is
  to identify the transformation of the returned map in 0x4224130.
- The two table bases referenced at 0x4216cb6 and 0x4217406 both
  have RELATIVE pointers at +24 to 0x4229370. That function references
  a format string containing `u64` and ` for SzPriv`. Its position
  between EpochTracker and EpochDelegation visitors does not prove
  staking ownership. The two large vote_global bodies also remain
  shared leads per #3928.

## Evidence

- Change types: non-ui
- Test results: Python 3.12, pyelftools 0.33, GNU ar and objdump 2.42 (`-d -Mintel`), rustc 1.95.0, opt-level 3, 16 codegen units, checked overflow, ThinLTO. Cargo.lock pins the repository vendor inputs. The Rust test checks zero, u64::MAX, three indent strings and initial capacities up to the encoded length.
- Proof of change: [records.json](records.json) and [body.bin](body.bin) preserve 523/573 equal raw bytes and 517/517 equal bytes outside relocations. Two clean builds agree. Replacing either key yields identical code and fails the literal check.
- Runtime logs: [offline.log](offline.log) records both key variants, opcode, symbol, displacement, dynamic slot and Location controls, Rust tests and the slice audit. Only the reconstruction runs.

```sh
p=research/work-items/RE-008-i3928-stake-pretty-115
python3 "$p/verify.py" --rebuild
cargo +1.95.0 --config 'source.crates-io.replace-with="vendored"' --config 'source.vendored.directory="src/node-runtime/vendor"' test --offline --locked --manifest-path "$p/Cargo.toml"
python3 "$p/slice.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

No credit for the caller, callees, original crate graph, unwind data,
the unresolved inventory leads or whole-component identity.
