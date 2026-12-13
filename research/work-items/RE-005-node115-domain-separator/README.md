# RE-005 · EIP-712 domain separator and ABI encoder

The action-wire target is Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
This extends the [domain fragment evidence](../RE-005-node115-eip712-domain-type/README.md)
and [wrapper digest cases](../action-wire-signing-digest-115/README.md).
The questions are whether 0x169e950 omits absent fields from both the
type and payload, how it represents the five values and which public
source accounts for the compiled implementation.

## Observed field layout

Slot 0x64e2178 points to 0x169e950. The input pointer arrives in RSI.
The table gives native byte offsets and the word included after the
type hash when the field is present. The type is `EIP712Domain(...)` with
only the selected labels, in order, separated by commas.

| Label | Presence | Value | Word |
| --- | --- | --- | --- |
| string name | +40 differs from 2⁶³ | pointer +48, length +56 | Keccak-256 of UTF-8 bytes |
| string version | +64 differs from 2⁶³ | pointer +72, length +80 | Keccak-256 of UTF-8 bytes |
| uint256 chainId | +0 | +8..40 | Little-endian scalar converted to big-endian |
| address verifyingContract | +88 | +89..109 | Twelve zero bytes followed by the address |
| bytes32 salt | +109 | +110..142 | Unchanged bytes |

[domains.py](domains.py) varies every presence mask over three value sets,
then checks ten lengths near word and Keccak rate boundaries and twelve
user and Exchange domains. It records the exact type and ABI bytes via
the sponge input hooks. A second replay includes the update and finalize
bodies at 0x5cda910 and 0x5cdad40. Allocator and libc memory operations
are modeled. This is static instruction analysis. No captured executable,
private key, chain access or external network is used.

A first literal mutation applied the instruction patch map to a data
address. It left the output unchanged because data reads bypass that map.
The retained control overrides the 16-byte data read at 0x47b7f9. The
result changes, as it also does for reversed chain, address and salt values.

## Compiled implementation

[build.sh](build.sh) selects only `ethers-core` and `tikv-jemallocator`
from the [locked sv1 graph](../RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.toml).
An initial build of the entire unrelated harness failed with pointer
mutability mismatches in openssl 0.10.73. The selected packages build
offline without OpenSSL. [driver.rs](driver.rs) keeps the separator
reachable in two ThinLTO links. [upstream.rs](upstream.rs) independently
checks all 118 separators against ethers-core 2.0.14. Application tests
use the project implementation in `src/action-wire/src/eip712.rs`.
The action callers continue to choose the established four-field domain.

| #115 entry | Dependency | Direct bytes equal | Bytes equal outside fields |
| --- | --- | ---: | ---: |
| 0x169e950 | ethers-core 2.0.14 domain separator | 3333/3523 | 3295/3295 |
| 0x169e350 | ethabi 18.0.0 encoder | 507/587 | 503/503 |
| 0x169bf30 | alloc iterator collection | 562/602 | 562/562 |
| 0x16a0370 | core token destructor | 361/401 | 349/349 |
| 0x16a1440 | core imported token destructor | 349/401 | 349/349 |
| 0x16a0590 | core token vector destructor | 172/192 | 168/168 |

Each of the 120 actual object relocation fields is four bytes. The
verifier reapplies the recorded PC32, PLT32 or GOTPCREL expression
at the #115 address, including the +5 addend for the overlapping
contract-name load. It checks local symbol references, dynamic imports,
the unwind PLT entry, 17 previously registered helper extents and their
target digests. It checks both literals and all 18 relative destinations
in two token tables. The helper bindings establish the compared caller
edges. They do not rebuild every transitive dependency.

The alloc diagnostic path matches byte for byte. Three ethabi locations
match source suffix, line and column. Their Cargo and vendored path
prefixes and lengths differ. The metadata replay tolerates a different
digest inside compiler-generated anonymous section names. Rebuilding in
a second checkout also changed the decimal ThinLTO promotion suffix on
the same Token destructor, from 6943045802350237786 to 12090111580557324767.
This blocked replay despite identical emitted bytes. The comparison now
numbers these suffixes by first occurrence, retaining distinct groups,
the Rust symbol hash and the original records. No instruction
or literal byte uses this rule. See [records.json](records.json) for the
raw names, full target bodies, differences, object fields, masks and
destinations and [rebuilt.hex](rebuilt.hex) for unmodified object bytes.

All six are dependency windows, with zero raw-equal, six normalized and
zero unmatched bodies among these six. They add no first-party bytes.
The fixed dependency count in `tests/test_first_party_byte_census_115.py`
needed six additional entries so the registry check includes these
windows. No acceptance gate changes. Diagnostic paths, the rest of
the signing code and final link layout remain separate. The dependency
versions are compatible candidates. The original Cargo graph is unknown.
Upstream terms apply to ethers-core (MIT or Apache-2.0), ethabi
(Apache-2.0) and Rust alloc/core (MIT or Apache-2.0).

## Evidence

Change types: non-ui

Proof of change: [domains.tsv](domains.tsv) gives the first comparison
of all 32 domain field subsets here, including zero versus absent
addresses and salts. [The Rust test](../../../src/action-wire/tests/domain.rs)
checks each type and separator and the existing 2,673 wrapper digest
fixtures check that the signing APIs still agree.

Test results: The Linux x86-64 offline replay uses rustc 1.95.0 with
optimization level 3, overflow checks, ThinLTO and the pinned allocator.
Both links match the six full function extents. The verifier rejects six
opcode changes, 120 shifted bindings and 18 changed jump entries.

Runtime logs: [validation.txt](validation.txt) records the domain replay,
Rust checks and byte comparison. Reproduce from the repository root.

```sh
d=research/work-items/RE-005-node115-domain-separator
python3 -B "$d/domains.py"
bash "$d/build.sh"
python3 -B "$d/compare.py"
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml --test domain --test digest_vectors
cargo clippy --offline --locked --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
