# RE-010 / RE-005 · Direct and multisig signer entries

Can the same public signature be followed from three action-wire entries
through the typed digest and recovery, including error handling? The input is
Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The comparison uses base `a8b1359677a3db8b9c87b3c6103701ad18a4ce67`
plus this packet and the [integration test](../../../src/hl-node/tests/action_signing.rs).
Addresses below are ELF virtual addresses. Function names describe the
observed data flow. The reconstructed Rust names and layouts are inferences.

## Entry and result layout

| Entry FDE, end exclusive | RSI input | Digest | Result for tag 418 |
|---|---|---|---|
| 0x36aadf0..0x36aaf0e | Action | Agent, 0x46e1cb0 | 20 address bytes at +2 |
| 0x421bb70..0x421c084 | Two 20-byte addresses and child pointer at +40 | Agent, 0x46e1cb0 | 20 address bytes at +2 |
| 0x3d38530..0x3d38675 | MultiSig | SendMultiSig, 0x46e2460 | 1 at +2, address at +3 |

RDI points to a 112-byte result, DL carries the chain selector, RCX points
to the context and R8 to the signature. All three forward 65 unchanged
signature bytes and a 32-byte digest through slot 0x64e0ad8 to
[public recovery at 0x1536a90](../RE-010-node115-action-public-recovery/README.md).
The inner entry inlines the named MessagePack and context hash. Its unwrap
location at 0x6483fc8 resolves to `l1/src/action/rmp_signable.rs` line 14
column 55, also observed in the [two constructors](../RE-010-node115-rmp-signable/README.md).

Injected outer constructor disagreements select chain error 147 before
nonce error 96, without hashing or recovering. Injecting a structure-hash
failure at each entry produces the text `Failed to make struct hash from values`
and reaches conversion at 0x4303490. Tag 126 carries the error pointer at
+8. These six injected cases establish guard and propagation behavior.
Reachability from a well-formed wire value remains unproven.

## Evidence

Change types: non-ui

Test results: On Linux x86-64, both independently linked comparison
executables agreed with the static instruction probes for all 98 triples
in [entries.tsv](entries.tsv). The integration test checks the public
named-map and typed interfaces using the same digests and results.
Of 294 recoveries, 153 returned an address, 69 returned curve error 3 and
72 returned recovery ID error 6. The first aggregate assertion miscounted
the two error groups. Recounting the original rows corrected the test
without changing any vector. All three signing tests passed.

Proof of change: [entries.py](entries.py) joins the existing MessagePack,
Keccak and public curve models at the actual call boundaries. It checks
the context suffix, typed preimage, digest, result extent and unchanged
inputs. The fast sponge uses the independent Keccak implementation.
Eighteen additional cases exercise the instruction path for the sponge.
Recovery uses the public compact signature and scalar boundary cases.
The comparison adapter covers noop, twapCancel and updateIsolatedMargin,
four chain selectors, vault and expiry presence, and varying signature
counts. It does not model the full Action serializer or live accounts.

Runtime logs: [validation.txt](validation.txt) contains the offline build,
probe, candidate comparison, mutation checks and integration test excerpts.
The captured ELF was read as data. Only the independent Rust binaries and
tests ran. The comparisons use no private keys or network operations.

## Type construction and comparison

Agent and SendMultiSig structure hashes call their respective type builders
at 0x14cef90 and 0x3bca050. Both reach the field encoder at 0x169f9c0.
[unmatched.json](unmatched.json) retains the indirect call sites and the
chain strings from 0x6479890 with lengths at 0x458700. SendMultiSig uses
0x41c5490..0x41c57e4 for `multi_sig_action_hash` and `nonce`. It drops
underscores and uppercases the next ASCII lowercase character. Repeated
underscores leave the flag set. A non-ASCII character consumes the flag
unchanged. [names.py](names.py) checks 100 [UTF-8 inputs](names.tsv)
including empty strings and allocation boundaries. Both Rust builds check
the result bytes and capacity. The [first candidate](initial-key.rs)
allocated up front and combined the two push sites. Its [655-byte body](initial-key.json)
missed the observed empty String initialization and growth paths.
[typed.rs](typed.rs) starts empty and uses a separate push for each branch.

[compare_entries.py](compare_entries.py) pairs complete STT_FUNC sections
with exact target FDEs. [records.json](records.json) retains target bytes,
body hashes, object relocations, call destinations, data references and
exception tables. [rebuilt.hex](rebuilt.hex) concatenates the raw source
bodies. Each four-byte PC32, PLT32 or GOTPCREL field is rebound with its
addend. No other code bytes are masked. Reproduction tolerates differences
in anonymous symbol hashes and ThinLTO promotion numbers in textual names.
The two local links must agree before that comparison.

| Matched group | Raw equal bytes | Equal outside relocations | Fields | Equal LSDA bytes |
|---|---:|---:|---:|---:|
| 8 first-party bodies | 5,365/5,904 | 5,336/5,336 | 142 | 380/380 |
| 33 dependency bodies | 4,819/5,419 | 4,787/4,787 | 158 | 404/404 |

One three-byte dependency matches raw. The other 40 require relocation.
The verifier rejects one instruction change per body, all 300 single-field
destination shifts and all 53 one-entry jump-table changes. It follows
the referenced vtables and records helper extents and hashes. A target
edge alone gives no match credit for a helper. The driver's unwrap location
differs from the target. The 16-byte downcast type identifier at 0x454e80
also differs. The object comparison does not establish linked data identity.

## Remaining mismatches

| Target | Rust bytes | Target bytes | Result |
|---|---:|---:|---|
| Agent struct_hash 0x14ceb60 | 1,068 | 1,068 | 53 differences outside relocations |
| SendMultiSig struct_hash 0x3bc9b20 | 1,326 | 1,326 | 83 differences outside relocations |
| Payload write_named 0x41d4870 | 1,197 | 702 | Unequal extents |
| Field encoder 0x169f9c0 | 2,505 | 2,467 | Unequal extents |

The first two retain their raw differences in [unmatched.json](unmatched.json).
The latter two also appear as unequal extents in the registry using
[unmatched.hex](unmatched.hex). None of the four receives match credit.
The experiment does not identify the original build flags, close the
[collector mismatch](../RE-010-node115-action-recovery-collector/README.md)
or establish parser acceptance or whole-component identity. No gate is
requested. The next question is which cleanup blocks account for the
Agent divergence beginning at offset 934.

## Reproduce

Run from the repository root with the pinned inputs, Rust 1.95.0,
Python 3.14.10 and a populated offline Cargo cache for the
[sv1 lock](../RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.lock)
and [consensus lock](../../../src/node115-consensus/Cargo.lock).
[build.sh](build.sh) sets x86_64-unknown-linux-gnu, optimization level 3,
overflow checks, eight units for each local rlib, ThinLTO for both links
and saved temporary objects under ignored `work/action-wire-115`.
The vendored secp256k1 build emits cfg and C initializer warnings.

```sh
d=research/work-items/RE-010-node115-action-signer-entry
bash "$d/build.sh"
python3 -B "$d/names.py"
python3 -B "$d/entries.py"
python3 -B "$d/compare_entries.py"
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test action_signing
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Signer registry replay after the lower Wave 1 withdrawal

RE-005 / RE-010 #3912, base `ef9306fec7ccbfb09972f4f3b5f2fad4c40f883a`.
Which bodies survive when every predicted address is excluded? Two fresh
ThinLTO links reproduced all eight first-party entries. The
[registry](../../byte-windows/fp-action-wire.json) now uses the untouched
object sections in [rebuilt.hex](rebuilt.hex) for all eight. Five rows
previously used [placed bytes](../RE-010-i3912-action-wire-remaining-relocations/comparison.json).
The outer recovery row was already correct. Two rows return after the
[withdrawal](../RE-005-node115-wire-low-wave1-withdrawal/README.md).

| Restored FDE | Raw equal | Equal outside RELA | Filled by earlier experiment | Further fields in Wave 1 |
|---|---:|---:|---:|---:|
| Agent type hash 0x14cef90 | 493/561 | 493/493 | 12 | 1 |
| Field name conversion 0x41c5490 | 838/852 | 836/836 | 2 | 2 |

The [registry checks](../../../tests/test_action_wire_signer_entries_115.py)
recompute each difference from #115. The eight records have 34 PC32,
46 PLT32 and 62 GOTPCREL operands, all four-byte zero fields with addend
−4 in the compiler output. Every decoded target agrees with the linked
record. The checks also follow the 35 distinct local function destinations
and verify their FDE boundaries and hashes. These edges alone give no
helper match credit. Across the eight functions 5,365/5,904 bytes agree
raw and all 5,336 fixed bytes agree. No function matches raw.

The earlier experiment filled 57 operands in seven functions and Wave 1
filled three more. Together they changed 238 bytes. The first test
expected 240, but the high bytes at decimal offsets 566 and 743 of the
field name helper were already zero. The historical Wave 1 generator now
finds Agent and rejects its masked source hash. Clearing the Wave 1 field
at +300 leaves twelve earlier predictions in its expected input.
Both placement archives and their original results remain diagnostic.

The [offline recheck](unplaced.log) records the two builds, the old
assertions, the field checks and the 294 public recovery cases. Use the
commands above and run the unittest modules listed in the log. The two
struct hash differences and two unequal helper extents above persist in
this build. No component gate changes.
