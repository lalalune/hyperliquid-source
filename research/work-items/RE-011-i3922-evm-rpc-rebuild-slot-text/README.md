# RE-011 #3922: recover storage-slot string decoding in the RPC handler

Component: evm-rpc. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `2d65fbbc2e27abef5b81df19bac953bd982b7eb6`.

**Implemented gap:** `eth_getStorageAt` previously required a nonempty `0x`/`0X`
string of at most 64 digits. The independently authored Rust decoder now tries
32-byte fixed hex first, then the observed numeric fallback. It supports
unprefixed decimal, binary/octal/hex prefixes in either case, underscores,
empty digit sequences, leading zeroes and the full unsigned 256-bit boundary.
The existing handler calls it and passes the resulting big-endian bytes to
`state.storage_peek`. No dependency or manifest changes.

## Evidence and scope

The earlier storage-read packet established the two variant attempts and
numeric helpers, but left implementation open. The active handler still had
only a hex-padding implementation. `git log --all` and the current component
paths were checked; my prior storage-key builder, unwind, prefix-layout and
read-adapter commits do not implement this string path. Their pending patches
are preserved. In particular, `lib.rs` is unchanged to avoid the pending
read-adapter's edit there. The seed catalogue contains no inferred seeds.
The last fetch reached `ee38fbde8`; neither implementation file changed between
base and that origin/main. No shared registry or gate edits.

The existing numeric dependency matches at `0x29fd610`, `0x29fdb60` and
`0x29fe3b0` are credited to the ruint-text-link and alloy-serde packets, not
counted again. This contribution recovers the missing composed string path
and its RPC use; it claims no new dependency bytes or raw identity.

`observations.json` records seven freshly checked complete FDE extents, original
file offsets, body digests and 40 compact instruction witnesses. `target.asm`
retains their instruction bytes with original ELF VAs and no trailing spaces.
Replay authenticates the whole ELF, parses FDEs/unwind index, and rechecks the
existing storage-read collector's instruction, transfer, relocation and data
obligations without regenerating its evidence. Static inspection only.

| Original ELF VA | Observation / supported interpretation |
| --- | --- |
| `0x2666d20..0x2666ec2` | Calls fixed variant at `0x2666d7b`; its error branch cleans up then calls numeric variant at `0x2666df9`. Successful tags remain distinct natively. |
| `0x21cf920..0x21cfc04` | Fixed variant's string arm calls through slot `0x64e1e48`, resolved by the existing relocation witness to `0x167a9c0`. Expected decoded length is 32. |
| `0x167a9c0` | Parity check, lowercase `0x` stripping, length check and hex classification. Uppercase `0X` proceeds through numeric fallback. Full extent/digest in observations. |
| `0x21cfe10..0x21d00c8` | Numeric string arm calls `0x29fe3b0` at `0x21cfeaf`; special zero and native error allocation remain separately recorded in prior evidence. |
| `0x29fe3b0..0x29fe42c` | Prefix dispatcher tails to decimal or power-of-two helpers. |
| `0x29fd610..0x29fd7d8` | Reverse digit traversal, underscore skip, radix validation, cross-limb carry and high zero acceptance; nonzero digits past bit 255 overflow. |
| `0x29fdb60..0x29fde11` | Forward chunk accumulation, underscore skip and four-word multiply/add carry. At radix ten the maximal fitting u64 power gives 19-digit commits. |

A newly exercised composition consequence: **a 64-character `0b...` string
containing only hex characters succeeds in the fixed arm**. For example,
`0b1` followed by 61 zeroes yields bytes `0b 10` followed by 30 zeroes;
it is not parsed as binary. The new tests distinguish that from `0b_1...`,
which forces numeric fallback. This follows the observed branch order, not
Ethereum conventions or target execution.

The Rust implementation uses four little-endian u64 limbs internally and
emits big-endian bytes for the existing backend. Decimal commits happen every
19 digits: an invalid byte before an incomplete final chunk is committed can
precede overflow. Power-of-two parsing visits digits from right to left, so
its first invalid/overflow result has different precedence. Its saturating
bit counter only affects positions already beyond the 256-bit value width.
Error categories are an owned Rust API; native error payloads, allocation and
unwinding are not reproduced.

## Reproduce

From the repository root, with the retained target, Git base commit, installed
Python 3.12.3, Capstone 5.0.7, rustc 1.95.0
(`59807616e`, 2026-04-14), and the existing offline Cargo dependencies:

```sh
make doctor verify > work/worker44/doctor-verify.log 2>&1
make reproduce > work/worker44/reproduce.log 2>&1
python3 research/work-items/RE-011-i3922-evm-rpc-rebuild-slot-text/replay.py
CARGO_TARGET_DIR=work/worker44/slot-replay/debug cargo +1.95.0 test --offline --locked -j 2 --manifest-path src/evm-rpc/Cargo.toml --test handlers_and_routing --test integration
sha256sum -c research/work-items/RE-011-i3922-evm-rpc-rebuild-slot-text/MANIFEST.sha256
```

`replay.py` accepts no arguments and writes only under ignored `work/worker44`.
It builds a transient copy of the base crate using its existing dependency
paths and lockfile, runs the same storage-handler regression, and requires its
observed `-32602` failure for decimal `10`. It then builds the changed crate
in debug and release profiles and runs four authored tests against each.
Only authored Rust is executed; captured instructions are neither run nor
emulated. Builds use at most two jobs. No network access is used by replay.

Checks include all 43 prior numeric vectors, all 256 single-bit binary inputs,
octal top-limb carry, maximum/first-overflow decimal values, 19-digit boundaries,
leading zeroes to length 4096, fixed-arm ambiguity, fallback after fixed-hex
failure, invalid signs/space/Unicode, and actual handler lookup/error results.
Four mutated original prefix operands fail the deeper static checker. Three
compiled source controls alter fixed-arm priority, decimal chunk width, and
reverse traversal; each must fail its boundary expectation.

## Results and remaining gaps

- `make doctor verify`: exit 0; analysis ready. Doctor still reports exact
  rebuild evidence incomplete. `make reproduce`: exit 0 for both inventories.
- Replay: expected baseline failure; 4/4 debug and 4/4 release tests pass;
  4 static and 3 source mutation controls reject. Logs retained in this packet.
- Existing regression suites: 10 handler/routing + 5 integration tests pass.
  Builds report an existing unused import in global-constants; it is untouched.
- Initial checks had two fixture mistakes: a binary test unintentionally
  selected fixed hex and the old-vector count was guessed above 50 rather
  than its actual 43. Both were corrected, and the ambiguity is now explicitly
  tested. The first chunk-width mutation used an insufficient 80-digit witness;
  its original failure is preserved in `initial-control-failure.log`. A 90-digit
  witness distinguishes the changed commit boundary and now rejects.

Full-suite/catalogue verification remains coordinator-owned. No compiler-body
comparison, normalization mask, relocated-byte score, target execution or
whole-component identity is claimed. Native serde non-string variants, map
parameters, complete error messages, runtime storage semantics, and allocator/
unwind closure remain outside this change. Existing dependencies are built,
not independently revalidated in full. No acceptance gate change requested.
Next: recover non-string JsonStorageKey admission and its native error projection
without broadening this string-only evidence into a complete RPC claim.

## Integrated storage parameters

The original handler hash was `ff36759c8becbfc99e096f54ec2c759055291fe91650afabec9f3667225f54b5`.
The new source pin includes the [numeric and array slot parser](../RE-011-i3922-evm-rpc-rebuild-slot-values/README.md)
and [named parameter adapter](../RE-011-i3922-evm-rpc-rebuild-storage-named/README.md).
Those packets test the additional input forms. The original text parser and
its archived target observations are unchanged.
