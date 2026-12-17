# RE-010 · Transfer handler inputs and ordered admission keys

Component `action-dispatch`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All target observations are static. Addresses are linked VAs.

## Six call paths

The [switch evidence](../RE-010-node115-dispatch-switches/arms.tsv)
identifies the central and direct entries. The verifier re-reads each
switch call and checks the key selector, the two shared admission calls
and the delegated handler in order. [sites.tsv](sites.tsv) records 236
selected instructions. The implementation in
`src/action-dispatch/src/transfers.rs` projects the arguments the
ordinary handlers pass on. The original caller stays in `HandlerCall`.
The effective key used by admission may differ.

| Index | Action | Central | Direct | Projected boundary |
|---|---|---|---|---|
| 29 | SpotSend | 0x2c09980 | 0x245b750 | 0x2c00460 to 0x2bfd360 |
| 40 | UsdSend | 0x2c17dc0 | 0x2457b20 | 0x2bfb080 |
| 57 | SystemSpotSend | 0x2c10d70 | 0x283ca00 | 0x2bfd360 |
| 69 | SendAsset | 0x2c1a930 | 0x246ce50 | 0x2c36330 to 0x2c343b0 |
| 71 | SystemSendAsset | 0x2c0c520 | 0x2c33690 | 0x2c343b0 |
| 81 | AgentSendAsset | 0x2c0fdb0 | 0x2c33240 | 0x2c36330 to 0x2c343b0 |

Offsets below start at the payload, eight bytes after the tag.
`ActionView` offsets start at the tag.

* UsdSend and SpotSend read the original sender's class from +0x3c of
  the record returned by 0x2a8a770. Values below 3 pass. Class 4 requires
  exchange +0x7b8. The remaining values require +0x7b9. Rejection is
  0x185. UsdSend checks the first string, clones it, checks the second,
  and passes those values and the qword at +0x50 to 0x2bfb080. This call
  still receives amount text.
* SpotSend checks destination length, parses the address, checks token
  and amount lengths, and passes a present time at +0x68. The helper
  at 0x2c00460 repeats the spot flag and token checks, converts the
  amount, and builds the kind-3 request. SystemSpotSend checks only
  class 4 against +0x7b8 with error 0x18a. It uses token +0, amount +8,
  destination +0x10, and an absent time. Token bounds precede this class
  check in the central selector.
* Both system amounts must be below 0x0ccc_cccc_cccc_cccc. One path
  compares against the first excluded value, the other against the last
  allowed value. The first two pairs of words in SystemSendAsset carry
  optional DEX indices. Token +0x20 and amount +0x28 precede destination
  +0x30 and optional source +0x44. The final nonce option is absent.
* The two named asset forms first resolve both DEX names and the token
  at 0x2c36940. After admission they pass six string headers, 24 bytes
  apart, to 0x2c36330. This parses the optional source at +0x78 before
  the required destination at +0. It then resolves token +0x48, scales
  amount +0x60 and resolves DEX names +0x18 and +0x30. The string
  limit is 100 bytes. A DEX name of `spot` contributes no DEX key.
* AgentSendAsset compares the indexed owners of the source (falling
  back to the original caller for an absent source) and the destination.
  At 0x2c3347a and 0x2c3357d a missing row retains the queried address.
  Both lookups use +0x3ca0 directly. Override entries do not establish
  common ownership. A mismatch returns 0x199 before forwarding. The
  original two addresses survive on success. Asset nonces come from
  +0xb0 for 69 and +0x90 for 81. Their names agree with the
  [wire schemas](../../../src/action-wire/src/eip712.rs) and
  [agent tuple](../../../src/action-wire/src/user/msgpack.rs).

## Parser and amount controls

Slot 0x64e0b88 resolves to 0x150d640. It removes one optional lowercase
`0x`, requires at least 40 remaining bytes and checks all surplus
characters for ASCII zero. The suffix must yield exactly twenty bytes
at slot 0x64e0b90 (0x5c4dab0). Two hex digits are required per byte.
Whitespace therefore cannot fit in a successful suffix, even though the
iterator can skip some whitespace. The wrapper converts failure to 0xbb.
Tests include a split UTF-8 character, uppercase X, mixed-case digits,
zero padding and a nonzero leading character.

Both amount paths use 0x43099f0, which first calls
[Decimal::from_str_exact](../RE-002-node115-rust-decimal-parse-bindings/roots.tsv).
On failure it tries [binary64 conversion](../RE-008-node115-factor-f64-decimal-source/README.md).
A parse refusal becomes 0xb0. The digits come from +0x49 of a 0x158-byte
token record. SpotSend requests mode 1 at 0x2c00539. The named asset
path compares the decimal to zero at 0x3c4a788, returns 0x172 on
equality, and requests mode 0 at 0x3c4a7bc. Both call 0x421e9d0.
The implementation reuses the existing L1 scaler. With two digits,
1.230009 succeeds on the tolerant path and fails exact scaling. At
1.23001 the scaled remainder reaches the excluded 0.001 threshold.

## Library comparisons

The token is first in the 48-byte iterator passed by 0x451e890 to
0x3dd26a0. The two optional endpoints remain separate even when equal.
The source uses two chained singletons and filters absent endpoints
before collecting. Chaining the two option iterators directly produced
a 749-byte vector collector against 486 bytes in #115. A single local
sort instantiation initially produced a 286-byte set collector with a
direct driftsort call. The separate stable-sort crate and local
unstable-sort root preserve the target's indirect driftsort call and
local insertion helper. The two extra sort roots are comparison inputs.
Only the five rows below are measured.

| Library body | VA | Raw equal | Equal outside object relocations |
|---|---|---|---|
| alloc BTreeSet collection | 0x451e890 | 259/287 | 259/259 |
| alloc vector collection | 0x3dd26a0 | 467/486 | 466/466 |
| alloc bulk construction | 0x38fff00 | 215/235 | 215/215 |
| core insertion sort tail | 0x43632b0 | 567/583 | 567/567 |
| alloc bulk push | 0x3585cf0 | 1809/1921 | 1809/1809 |

[records.json](records.json) retains complete FDE and object extents,
input hashes, raw differences, actual relocation records, code and
data bindings. [rebuilt.hex](rebuilt.hex) is unlinked Rust output.
3,317/3,512 bytes match raw and 3,316/3,316 outside 49 four-byte
PC32, PLT32 and GOTPCREL fields. No complete function matches raw.
All 25 entries in the five PC-relative jump tables are compared after
accounting for each table base. The verifier checks the allocator's
assertion bytes, file path and four location records. All five functions
are dependency windows. They contribute zero first-party handler bytes.

The six central wrappers remain outside these counts. Preliminary Rust
experiments for 40 and 57 reproduced the extents but scheduled a stack
address calculation on the other side of the iterator stores, leaving
56 and 41 byte differences outside relocations. Preliminary 69 and 81
wrappers emitted out-of-line cleanup and differed in extent. No identity
claim for any transfer wrapper, timed implementation or exchange sink.
Account class and token metadata are caller-supplied projections. Missing
metadata and truncated buffers are safe input errors. Allocation failures,
unwinding, error payloads such as the owned unknown token, the scaler's
lazy global, ledger effects and subsequent nonce handling remain open.

## Evidence

Change types: non-ui

Test results: Linux x86-64, base `043140db1f03cf49f10d462436a5f385ad28abb3`.
[Offline log](validation.txt) with two independent dependency builds,
five Python checks, 62 release tests including seven transfer cases,
and Clippy with seven existing vendored secp256k1 cfg warnings. Run from
the repository root with the pinned offline crates available.

```sh
a=research/work-items/RE-010-node115-transfer-handlers
export PYTHONDONTWRITEBYTECODE=1
python3 "$a/verify.py" --rebuild
python3 -m unittest -v tests.test_action_dispatch_transfer_handlers_115
cargo +1.95.0 test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path src/action-dispatch/Cargo.toml -- -D warnings
(cd "$a" && sha256sum -c MANIFEST.sha256)
```
