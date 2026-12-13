# RE-010 / RE-005 · Node #115 Agent and SendMultiSig preimages

The two callers construct different signables from one serialization rule.
This packet covers their complete FDEs, including the encoding failure and
cleanup paths. The input is Linux x86-64 `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The working tree is based on `043140db1f03cf49f10d462436a5f385ad28abb3`.

| Target | Input at RSI | Raw equal | Equal outside disp32 | Relocations | LSDA |
|---|---|---:|---:|---:|---:|
| 0x36aa9a0..0x36aade6 | Action | 1,012/1,094 | 1,006/1,006 | 22 | 68/68 |
| 0x3c267e0..0x3c26bec | MultiSig body | 963/1,036 | 956/956 | 20 | 64/64 |

## What the two functions do

The Agent caller at 0x36aae0d passes the action to 0x36aa9a0. Its serializer
0x36b1600 dispatches on the action tag. In contrast, 0x3c267e0 calls 0x3c27530
with the untagged multisig record. Its three fields are signatureChainId,
signatures and payload. The nested action still includes its type.

The context at RCX holds an expiry tag at +0, expiry at +8, nonce at +16,
vault tag at +24 and address bytes at +25. Both callers append the big-endian
nonce to the named MessagePack record. The vault byte equals one for a
present 20-byte vault and zero otherwise. A present expiry adds a zero byte
and a big-endian u64. The vault branch reads one byte and the expiry branch
reads four bytes. Both compare to exactly one. The noncanonical tags in
[cases.tsv](cases.tsv) are static branch controls, outside the Rust Option API.

The Agent output places a one-byte String at +0, the digest at +24 and a
native U256 containing 1337 at +56. Selector 3 produces `a`, the other
three produce `b`. SendMultiSig copies the four chain ID limbs from +72
to output +0, places the digest at +32, the nonce at +64 and the selector
at +72. Names are interpretations tied to the
[signing routes](../RE-005-node115-action-signing/README.md).

## Comparison limits

[driver.rs](driver.rs) is an independent comparison harness using the
[locked upstream inputs](../RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.lock).
Only the three serializer arms in this experiment are present. A first
candidate with a separate local for the Agent connection ID emitted 1,088
bytes. Passing the digest to the constructor directly enabled reuse of the
Keccak stack slot. No stack offsets or branch bytes are masked.

[bindings.py](bindings.py) requires the complete STT_FUNC section and FDE
to have equal extents. It retains each original field and destination,
checks PC32, PLT32 and GOTPCREL displacements, tests binding, and compares
the exception tables. Nine callee FDEs have prior registry entries. The
memcpy import and unwind PLT symbol resolve separately. The two unwrap
literals match. Each vtable has a 24-byte value, alignment eight and drop
and Debug edges. Both target Location records identify
`l1/src/action/rmp_signable.rs` line 14 column 55. The driver's source
location differs. The regenerated record check ignores only the hexadecimal
suffix inside anonymous object names that can change with Cargo's cache path.

The complete serializer, drop and Debug bodies are outside these two windows.
The byte claim applies to this optimized rebuild. The ordinary Rust API is
checked for the same 204 connection IDs in
[multisig_wire.rs](../../../src/action-wire/tests/multisig_wire.rs).
The third location at 0x421bb70, subsequent typed signing and recovery,
linked data, full component ownership and whole-program identity remain
separate. No gate changes.

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) covers two ThinLTO links,
the first-party census, action-wire closure checks, focused Rust tests
and Clippy. Registering both FDEs made the previous hardcoded census
assertion fail at 4,891 versus 4,889. Only the two first-party totals
needed the additional two rows. All original mutation checks remain.

Proof of change: [records.json](records.json) includes target bytes,
relocations, raw mismatches and unwind tables. [rebuilt.hex](rebuilt.hex)
contains the original two object sections concatenated in record order.
[vectors.py](vectors.py) compares both local builds with the static instruction
model. The cases vary tag, integer sign and width, nonce, vault, expiry,
selector, chain ID and signature count. Empty, 15- and 16-entry signature
lists exercise different MessagePack lengths. Allocation, copying and the
CPU feature cache are modeled. The fast pass intercepts Keccak update and
finalize and computes the sponge locally. A second pass through 28 selected
hashes follows the target Keccak instructions.

Runtime logs: [validation.txt](validation.txt) includes the original count
failure and the successful rerun. Only the new Rust harness and repository
tests were executed. No captured node, network access or key material is
required. Run from the repository root with a populated offline Cargo cache.

```sh
d=research/work-items/RE-010-node115-rmp-signable
bash "$d/build.sh"
python3 -B "$d/bindings.py"
python3 -B "$d/vectors.py"
python3 -B -m unittest tests.test_first_party_byte_census_115 tests.test_action_wire_closure_115 -v
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml --test multisig_wire
cargo clippy --offline --locked --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
