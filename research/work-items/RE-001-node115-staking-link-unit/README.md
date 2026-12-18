# RE-001 #3929 · Staking link bare variant decoder

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 1b5e74fa7d. Staking, one complete empty-attribution FDE from
RE-001-node115-fde-residual-ledger-s3. Static analysis only. No gate change.

## Evidence

All addresses are ELF VAs, ends exclusive. The MessagePack enum decoder
0x2f3c870..0x2f3ca9b calls 0x4683bb0..0x4683c71 at 0x2f3c933. Its
one-entry map path at 0x2f3c9ed instead calls 0x32624a0 directly.
The bare path calls that same selector at 0x4683bc7 and propagates
a 32-byte result if byte zero differs from 9. Otherwise byte one
selects index 0, 1 or the remaining case. The selector calls the
bytes and string visitors 0x468cb90 and 0x468cd50. The latter loads
0x6491e68 at 0x468cdc6, pointing to Requested, TradingUser and
StakingUser in that order. See also RE-008-alt-selector-tables.

The first two cases pass 0x64919a8 (staking_user), the third passes
0x64919b8 (trading_user), each with count one. All three call
0x3046ce0, which formats an error expecting "struct variant"
(0x6464f40). This supports a serde-derived StakingLink visitor
specialized for rmp-serde UnitVariantAccess. Its field descriptors
are still passed even though the callee ignores them. The existing
dependency comparison at 0x3046ce0 labels a newtype method. The
literal and this call path identify a struct variant use of that body.
No helper is registered again.

## Comparison and limits

Two clean builds give the same 193-byte compiler body. Raw agreement
165/193, 165/165 outside four PLT32 calls and three PC32 data operands,
all four bytes with addend -4. One relocation-qualified window, zero raw
windows. census.json records both raw differences and resolved operands.
bodies.bin contains unmodified object code. Each operand bit flip passes
masking and fails resolution. Eight stable byte flips fail comparison.
The field checks follow object R_X86_64_64 and target RELATIVE pointers
and compare lengths and contents. The CIE and CFA agree, no LSDA.
A shortened frame fails. The distinct probe map visitor is 147 bytes.

All three emitted struct_variant helpers match 83/83 outside their
fields at 0x3046ce0 with equal frames. Their nested operands and vtables
remain open. The same-build any_inner is 1776 bytes against 1769
at 0x32624a0. The complete probe body is retained in census.json.
The selector and both map and bare paths need a joint linked comparison.
The array payload is a layout witness. No address wire encoding, exact
source spelling, complete staking inventory or ELF identity is asserted.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7 and rustc
1.95.0. The locked offline harness uses vendored serde 1.0.229 and
rmp-serde 1.3.0, release opt-level 3, overflow checks on, ThinLTO,
16 codegen units and -Csave-temps. Tests run only the independent
probe, covering the three numeric and string tags, bare rejection,
map success, truncation and unknown tags.

```sh
p=research/work-items/RE-001-node115-staking-link-unit
d=$(mktemp -d work/link.XXXXXX)
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$p/probe/Cargo.toml" --target-dir "$d/test"
python3 "$p/census.py" "$d" --build
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register.py"
python3 tools/byte_window_overlaps.py
```

Initial capture uses --write on census.py. Registration uses register.py
--register followed by make catalogue. Only fp-staking receives the window.
