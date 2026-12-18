# RE-005 · #3912 · The evmRawTx payload and its indented JSON tag

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e8398345f8ca27a2cc60595f7031bc1f887f523a`. Addresses are ELF VAs.

## Evidence

- Change types: non-ui
- Test results: [Offline checks](offline.log) include two independent compilations per setting with the same locked dependencies, an error-propagating control, output checks against the reconstructed full Action enum and 11 Python tests.
- Proof of change: [Rust probe](pretty.rs), [full compiler bodies and fields](compiler.json), [per-site comparisons](comparison.json), [replay](verify.py) and [corruption tests](../../../tests/test_action_wire_evm_pretty_115.py). Six whole FDEs agree at 3,642/3,642 fixed positions and 3,657/4,074 raw positions. No whole raw matches.
- Runtime logs: [Build and static replay](offline.log). Only independent test programs ran. No captured artifact execution, keys, transactions or live inputs.

## Observations

The [value-writer trace](../RE-005-i3912-action-evm-json/README.md) identified
three callers by the tag `evmRawTx`, struct name `EvmRawTxAction`, key
`data` and the slice passed at +188. This packet bounds and compares each
whole caller and the tagged struct serializer it calls at +40. It confirms
the two writers share the same key function within each path.

| Dispatcher | Payload | Tagged struct | Key | Value | Raw payload | Raw tagged |
| --- | --- | --- | --- | --- | ---: | ---: |
| 0x2bc95f0 | 0x29aaed0 | 0x260fcc0 | 0x26077c0 | 0x25ce7e0 | 510/574 | 704/784 |
| 0x36aef70 | 0x44b0f90 | 0x471ba50 | 0x4713ba0 | 0x467f1e0 | 513/574 | 704/784 |
| 0x4d81e00 | 0x4f08800 | 0x5116100 | 0x510d230 | 0x50b45f0 | 517/574 | 709/784 |

The payload passes a 14-byte name and a field count of one. The tagged
serializer adds the tag field, calls the key function at +334 and the
string escape helper at +445. The payload calls that key function again
at +116 with `data`, writes a colon and a space, then loads the pointer
and length at +8 and +16. The call at +188 has no following error test.
The successful nonempty path decrements the indent, writes a newline,
copies indentation when needed and closes the object with 0x7d. The Rust
tests exercise this path inside arrays with zero, two-space and tab
indentation. They also check empty inputs, leading zeros, all byte values,
length boundaries and vector growth.

## Accounting and referents

The [payload](payload.hex) is an independently written Action implementation.
Only its three FDEs, 1,722 bytes, count toward action-wire. The three
[tagged](tagged.hex) FDEs, 2,352 bytes, are charged to vendored crates.
The 520-byte key functions already have
[comparisons](../RE-002-node115-json-compound-writers-link/README.md).
The four-unit build also agrees there at 480/480 fixed positions in each
case. This contextual check and the earlier value writers receive no new
credit.

Each file preserves an unlinked STT_FUNC without filling any operand. The
comparison masks only four-byte ELF fields with addend -4. The payload has
five PC32, seven PLT32 and four GOTPCREL fields. The tagged serializer has
eight PC32, seven PLT32 and five GOTPCREL fields. Each additional copy
passes the [reuse check](../RE-005-node115-reuse-callee-audit/README.md)
against its lowest address, including the direct helpers and GOT slots.
The replay resolves the memcpy import by dynamic symbol. It verifies the
other slots by relative addend and destination FDE size. Symbol names for
these internal callees are compiler-side identifications.

For PC32 loads of RawValue constants, each PCMPEQB reads 16 bytes. The
unlinked constant pool places another vector after the first. The recorded
compiler evidence retains that trailing data, while the referent check
compares exactly the bytes the instruction reads. The diagnostic pointers
are checked through both relocation levels. Build roots and crate version
suffixes are excluded when comparing file names. In particular, the tag
field count increment points to `serde/src/private/ser.rs` at 293:67.
The indent increment and decrement point to `serde_json/src/ser.rs` at
2022:9 and 2032:9. The unreachable branches identify 664:42 for the value
and 641:42 for the key. Tests change every masked operand, fixed bytes,
literal data, panic coordinates, GOT referents and callee bodies.

## Limits and negative results

The [earlier indented build](../RE-005-node115-tagged-serializer-struct/README.md)
produced a 506-byte candidate. The new single-unit build yields the
784-byte tagged function, a 570-byte payload and a 515-byte key. Four
units yield the 574-byte payload and 520-byte key but a 510-byte tagged
function. Both builds yield a 228-byte value helper versus 235 in the
target. The earlier 235-byte writer comparison uses a different projection.
These are separate function comparisons. A single build reproducing the
entire chain is still missing.

The probe keeps the two measured functions addressable outside their
bodies. A fourth word with possible interior mutability models the observed
load timing. Its type and ownership are unknown. The string write assumes
the in-memory vector sink. Propagating a generic error in the four-unit
control adds a return-value test at +193 and yields 586 bytes for the
payload despite identical JSON in the tests. No unequal candidate is
truncated, padded or counted. No inference about a fallible writer,
MessagePack, a signing preimage, original compiler options or full-module
identity follows from this result. The identity gate remains open.

## Replay

From the repository root, use the locked RE-010 harness with Rust 1.95.0,
ThinLTO, optimization level 3 and overflow checks. The dependency build
selects serde 1.0.229, serde_json 1.0.154, const-hex 1.20.0 and
tikv-jemallocator 0.6.0. The fresh object reader uses pyelftools 0.33.
The target checks use Capstone 5.0.7. Use a fresh output directory.

```sh
p=research/work-items/RE-005-i3912-action-evm-pretty
bash "$p/build.sh" work/evm-pretty
python3 -B "$p/verify.py" --builds work/evm-pretty
python3 -B "$p/verify.py"
python3 -B -m unittest -v tests/test_action_wire_evm_{pretty,json}_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
