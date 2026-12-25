# RE-009 · #3923 · Typed named checkpoint values

For component `abci` on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
which named checkpoint fields can be decoded into owned values and
re-emitted byte for byte by independent Rust code?

The [core decoder and writer](../../../src/node115-abci/src/state/named_checkpoint_typed.rs)
cover **46 of 58 Exchange children and 8 of 16 Locus children** in these
two fixtures. Exchange slot zero contains Locus. These counts describe the
evidence in this packet. Separate modules can replace stand-ins with their
own replayed values without changing either fixture.

A dash in the last column of `boundaries.tsv` indicates that the reader
did not supply a value to either writer.

The base `3ec973d625a1aced38545d4d46000651ed099323` supplied the
[named framing callback](../../../src/node115-abci/src/state/named_checkpoint.rs)
and seven groups of Exchange readers. It lacked a joined typed reader and
writer for those groups. The new core connects them, adds eight Locus fields
and adds the five Exchange fields below. This run used the upstream ABCI
lockfile from `e640d27065b6e198c0e5ab925b3a8ab660f7132f`. The original
base failed locked dependency resolution because its node115-db dependency
on vendored shlex 1.3.0 was absent from the lock. No manifest changed.

## Observations from #115

[Replay](verify.py) authenticates the ELF and uses the shared x86
interpreter and one-entry map harness from the
[tracker](../RE-012-i11358-state-file-trackers/),
[map](../RE-012-i11358-state-file-address-maps/),
[small record](../RE-012-i11358-state-file-small-records/) and earlier
field packets. Addresses here are ELF virtual addresses.
[Raw operands](operands.tsv) include corresponding file offsets.

For Exchange the harness interprets `0x2fd7260` on one key and stops at
`0x2fda834`. For Locus it enters `0x332c430` through the `locus` arm and
stops at `0x332de6e`. Both stops precede required-field checks. Every
positive value must be consumed in full. The harness gathers the stored
words and live allocations into synthetic writer inputs according to the
[compact and expanded layouts](../RE-009-node115-checkpoint-to-root-slots/).
This assembly is an inference. The complete visitor result and allocator
ABI remain unresolved.

The five additional Exchange arms all pass `rsp + 0xb38` in RDI. The
verifier checks each arm, call, reader FDE start and byte equality between
this scratch result and the final field copy in the same visitor frame.
The following table gives the successful copy extents used in this replay.

| Slot and field | Reader call → entry | Final offset | Bytes | Named writer helper |
| --- | --- | ---: | ---: | --- |
| 3 `agent_tracker` | `0x2fd8722 → 0x315a860` | `+0x4478` | 360 | `0x4d6fce0` |
| 6 `sub_account_tracker` | `0x2fd8c70 → 0x318db60` | `+0x3cf8` | 144 | `0x5677f60` |
| 18 `spot_twap_tracker` | `0x2fd8d42 → 0x3235f10` | `+0x1c60` | 88 | `0x5673650` |
| 48 `validator_l1_stream_tracker` | `0x2fd80d7 → 0x3387290` | `+0x5c0` | 64 | `0x5675790` |
| 58 `msc` | `0x2fd8164 → 0x31050e0` | `+0x3d88` | 248 | `0x5675850` |

The compact writer at `0x5480950` and expanded writer at `0x5481900`
run in the interpreter from their FDE starts through return. They use
named options `00 04 00 01 00`, a preallocated output vector and the
original helpers for the selected fields, including timestamp formatting,
row iteration and the empty `aux` array. The harness models allocation,
libc copies and comparisons, selected error constructors and the initialized
thread-local state for the seven insertion-ordered tables. The latter
uses 16 fixed bytes followed by an initialized flag. The interpreter
handles the FS-relative operands at the explicit PCs in `THREAD_OPS`.

For these two envelopes only, 20 child calls receive positive fixint
stand-ins and their key when the caller delegates it. No schema is
established for those bytes. The [replay rows](replay.tsv) give each
tested field's reader arm or nested target, both writer call sites, writer
target, source offsets, raw input, emitted bytes and a refused wrong type.
The verifier reads each emitted value again and checks the stored details
of the seven existing reader groups and selected Locus words. It does not
compare unused option payloads, padding or allocation addresses across
independent runs. For each of the five new Exchange fields the compact
writer must also emit identical bytes after the second read.

| Synthetic envelope | Total bytes | Typed value bytes | Inputs changed by writer |
| --- | ---: | ---: | ---: |
| [Populated](populated.rmp) | 7,302 | 6,122 | 38 / 54 |
| [Alternate](alternate.rmp) | 3,318 | 2,138 | 27 / 54 |

The two named writers agreed on every byte of both envelopes. The seven
existing groups cover scalars, clocks, guards, gas auctions, small records,
user maps and trackers. Locus covers `ctx`, `chn`, `pdl`, `uaR`, `qus`,
`hcm`, `pmu` and `msc`. The [Context encoder](../../../src/node115-context-encoder/src/lib.rs)
supplies the 13-field writer. The [ExchangeMisc decoder](../../../src/node115-assets/src/exchange_misc.rs)
reads slot 58 with a local depth bound of 32. Both source files are reused
by path with their own types.

## Field order, defaults and negative controls

[Additional cases](boundaries.tsv) record 35 successful reads whose
outputs agree across both writers and are read back in full, 45 returned
errors with the observed error tag and unread count, and 5 nonce invariant
branches. Twenty of the 85 cases directly mutate the populated named
writer output. Each of these five slots has both a named mutation that
rewrites to the original bytes and one that fails. The other 65 cases
exercise the one-field visitor with independently constructed inputs.

| Exchange slot | Written and re-read | Returned error | Invariant reached |
| --- | ---: | ---: | ---: |
| 3 | 5 | 7 | 5 |
| 6 | 6 | 6 | 0 |
| 18 | 16 | 14 | 0 |
| 48 | 5 | 6 | 0 |
| 58 | 3 | 12 | 0 |

* In slots 3 and 6 the ordered pair arrays retain input order, including
  descending keys. Duplicate keys fail. Main and extra agent rows suppress
  absent expiry times and extra agents suppress empty names. Subaccounts
  preserve the empty name. The pending removals set orders by address then
  time and collapses equal pairs.
* The nonce reader at `0x4227d30` checks unsigned strict increase. The
  comparisons at `0x4227e19` and `0x4227e38` each branch on `jb`.
  Duplicate and descending inputs reach the call at `0x4227e57` through
  relocation `0x64df6b8 → 0x1680e80`, followed in the caller by `ud2`.
  The message is `nonce invariant` at `0x7c958c`. Location `0x6483ff8`
  resolves to `l1/src/nonce_set.rs` line 141, column 13. An initial
  unbounded probe halted on unmapped data `0x6500090` at `0x5c9f157`
  later in the failure path. The five recorded probes stop at the assertion
  entry and check the call site, message and Location arguments. They make
  no claim about unwinding or process behavior. Rust safely rejects the
  noncanonical orders after set decoding and re-encoding.
* Slot 18 emits the heap array with parents ordered by time, user and TWAP
  ID. Equal entries survive. The tests distinguish those three comparisons
  from sorting all siblings. Schedule flags `r` and `R` omit false values.
  The optional price keeps nil. It and the required trigger price both
  reject zero. Duration accepts signed zero and a positive subnormal.
  Negative or NaN duration fails. Short field names without established
  business meanings stay short in the [Rust types](../../../src/node115-abci/src/state/named_checkpoint_typed/exchange.rs).
* Slot 48 orders by address, allows nil for the median, preserves NaN
  payloads, and refuses a zero bucket size. Slot 58 writes all twelve
  members after applying defaults. Cases check both oracle sources, both
  account variants, a nonzero price and `aci`, and a finite nonnegative
  duration. User addresses use lowercase `0x` text. The unrelated slot 44
  uses bin8 for each 20-byte member.
* Locus `msc` is separate. Its helper at `0x5677a50` loads a flag at
  `+0x3a`, a pointer to `0x45a1c4` at `0x5677cb6`, length **4** at
  `0x5677cc2`, and calls `0x56783a0` at `0x5677cca`. The exact key is
  **scri**. The [earlier projection](../RE-009-node115-rmp-locus-misc-root/)
  checked a three-byte prefix. Replacing `scri` with `scr` on the true
  case makes reader `0x328f250` store false. The earlier packet is preserved.

## Admission and limits

`decode_named_checkpoint` requires the named writer's complete frame,
exact known values, key order, counts, `aux` and end of input. These
are local admission rules. #115 per-field readers accepted 65 inputs in
[replay.tsv](replay.tsv) and 35 in [boundaries.tsv](boundaries.tsv)
which the named writer changed. The typed projection keeps no original
bytes for known fields. `encode_preserving_opaque` reuses only slices
listed by `opaque_fields`. The [wire helpers](../../../src/node115-abci/src/state/named_checkpoint_typed/wire.rs)
use fixmap through 15 members and map16 above that boundary, counting
only members actually emitted. Map32 records are outside this profile.

This packet leaves Locus indices 1, 2, 3, 4, 8, 10, 11, 12 and Exchange
slots 1, 2, 8, 9, 10, 31, 32, 39, 41, 53, 56, 57 as stand-ins. Their
MessagePack boundaries alone are checked here. Neither frame is suitable
for node restore. The evidence covers neither a real checkpoint or block
sequence nor root production, cross-field consistency, alternate formats,
failure ABI, allocator behavior or a complete target visitor. Wire bytes
were compared without masking. Compiled two-build identity, helper,
relocation, data and whole-ELF closure remain unmeasured. No registry
window or progress gate is requested. The next step is to replace the
stand-ins with independently replayed values and test their joint framing.

## Reproduce

The [offline Linux log](offline.log) at `094b568c5bef2108e9023ec4404817bcd19fcde1` records the compiler and interpreter
versions, target, file digests and test outcomes for the core in isolation.
All 85 tests in 17 binaries passed. They include 12 typed integration tests
and two header unit tests. The compiler reported five warnings in vendored
shlex 1.3.0. The log omits the private working directory prefix.
For this run `pub mod named_checkpoint_typed;` was registered once in
`src/node115-abci/src/state.rs`. The crate uses its locked dependencies and
standard debug test profile. Tests execute reconstructed code only. The
target is opened as data. From the repository root with the authenticated
artifact present, run the following in Bash. Add `--write` to the Python
command to regenerate the two envelopes and the three TSVs.

```sh
p=research/work-items/RE-009-node115-abci-typed-checkpoint
export CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1 CARGO_NET_OFFLINE=true
python3 -B "$p/verify.py"
rustfmt +1.95.0 --edition 2024 --config skip_children=true --check \
  src/node115-abci/{src/state/named_checkpoint_typed,tests/named_checkpoint_typed}.rs \
  src/node115-abci/src/state/named_checkpoint_typed/{exchange,locus,wire}.rs
cargo +1.95.0 test --offline --locked --quiet --manifest-path src/node115-abci/Cargo.toml \
  --lib --test named_checkpoint_typed --test named_checkpoint --test state_scalars \
  --test state_times --test state_guards --test state_gas_auctions --test state_records \
  --test state_maps --test state_trackers --test state_file --test state_file_forms \
  --test state_file_excess --test state_file_inputs --test state_multi_sig_tracker \
  --test state_locus_ust --test state_vaults -- --show-output
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [Rust integration tests](../../../src/node115-abci/tests/named_checkpoint_typed.rs)
check both exact outputs after replacing the typed groups, all 108
wrong-type inputs, all 65 rewritten inputs, all 85 boundary cases, every
truncation of the 7,302-byte populated envelope, duplicate keys and invalid
caller edits. The 35 successful boundary cases each replace just one typed
group in the populated checkpoint before re-encoding. Additional tests
compare the fixmap and map16 headers to the interpreted envelope and check
sparse records on both sides of the 15/16 boundary.
