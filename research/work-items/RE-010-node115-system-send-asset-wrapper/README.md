# RE-010 · SystemSendAsset at 0x2c0c520

Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations

Arm 71, tag 0xcd, has signed table entry 0x609f00 + 71 × 4.
The landing at 0x2bda97d advances R15 by eight. The call at
0x2bda98d enters the full 1,535-byte FDE 0x2c0c520..0x2c0cb1f.

After resolving the user and probing both prior keys, the wrapper
checks two optional exchange indices and then the token. The following
offsets start at the payload pointer.

| Site | Present when | Index | Exclusive limit | Failure |
|---|---|---|---|---|
| 0x2c0c7d1 | dword +0 equals 1 | +8 | exchange +0x7d0 | 0x156 |
| 0x2c0c802 or 0x2c0c81d | qword +0x10 is nonzero | +0x18 | exchange +0x7d0 | 0x156 |
| 0x2c0c80d or 0x2c0c84f | always | +0x20 | exchange +0xb8 | 0xfa |

On each successful present index the wrapper writes 0x156 to a
temporary and calls 0x44e0810. For this discriminant the signed
comparisons at 0x44e0818 and 0x44e084b lead to the subtraction at
0x44e0852. The result 0x66 exceeds 0x19, so execution would go to
the pops and return at 0x44e09ca. The call is consistent with cleanup
of an unused error. Other discriminants can take different paths.

At 0x2c0c890 the 48-byte iterator goes to the same collector as
[UsdSend and SystemSpotSend](../RE-010-node115-usd-system-spot-wrappers/README.md).
0x2c202b0 and 0x2c206b0 check the effective user. The latter has
flag zero. The original reference reaches 0x2c33690 at 0x2c0c93e.
Its 0x1a2 success maps to outer tag 14, errors to 15.

There is a width distinction on corrupted inputs. The later handler
checks token and amount before testing the entire first qword against
zero at 0x2c336de. The [regression test](../../../src/action-dispatch/tests/transfers.rs)
uses all four combinations of valid tags, with out-of-range payloads
under absent tags. It also distinguishes 2, 1 shifted left by 32 and
that value plus 1, with competing invalid token and amount cases.
These corrupted fixtures exercise the checked byte-view API. They
are never interpreted as Rust enum objects or accepted wire examples.

## Comparison

The [new root](handlers.patch) extends the previous harness. It models
the second optional index as an Option on canonical decoded inputs.
The first tag is a dword. Other payload fields are opaque. A
[control projection](control.patch) uses a separate qword tag and
index for the second endpoint. The same settings give the full length,
but nine bytes differ outside relocations. The R12 and R13 assignments
for the second tag and token are exchanged. The [default pipeline](default.hex)
on the typed projection gives 1,530 bytes, so no aligned comparison
is made for that object.

Two independent builds use rustc 1.95.0 and its LLD 22.1.2. The
compiler runs memcpyopt before the O3 ThinLTO pre-link pipeline and
uses LLVM branch weights 3 and 2 for the hints. The weights are
compiler parameters chosen for this comparison. They do not establish
production frequencies or the original build settings.

1,470 of 1,535 bytes agree directly, and all 1,467 outside the 17
relocation fields agree. There are twelve PLT32, four GOTPCRELX and
one PC32 fields, each four bytes. Each must agree with the expected
instruction, symbol, addend and destination, including dynamic bindings.
Every position is mutated once. All unmasked changes break the byte
comparison and all operand changes break a destination check. No
registers, local branches or other bytes are ignored. This is one
relocation-qualified body, zero raw matches. The caller, helper and
handler implementations, data, unwind metadata and final layout
remain separate comparisons.

## Evidence

Change types: non-ui

Test results: Linux x86-64 worktree based on `043140db1f03cf49f10d462436a5f385ad28abb3`. Ten transfer tests passed in each profile. The dispatch Clippy check and seven Python closure and call-site checks passed. The secp256k1 dependency emitted configuration warnings. See the [validation log](validation.log).

Proof of change: [Comparison records](records.json) preserve both aligned results, the default object length and relocations, resolved targets and source hashes. [Typed](rebuilt.hex) and [word control](negative.hex) sections retain the raw unlinked bytes.

Runtime logs: [Offline comparison](comparison.log) covers both builds, the control and all 1,535 mutations. No captured executable ran.

## Replay

Use Python 3.14, Capstone 5.0.7 and rustc 1.95.0.

```sh
e=research/work-items/RE-010-node115-system-send-asset-wrapper
h=research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness
d=$PWD/work/re010-dispatch
for i in 1 2; do
  CARGO_TARGET_DIR="$d/probe-$i" CARGO_BUILD_JOBS=2 cargo +1.95.0 rustc \
    --offline --locked --release --manifest-path "$h/Cargo.toml" -p ad_val_ref -- -Csave-temps
done
python3 -B "$e/verify.py" --probe "$d/probe-1" "$d/probe-2"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test transfers
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml --test transfers
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
python3 -B -m unittest -v tests.test_action_dispatch_closure_115 tests.test_action_dispatch_callsite_graph_115
make catalogue
python3 -B -m unittest tests.test_node115_catalogue.CatalogueTests.test_dependency_bytes_do_not_count_as_first_party tests.test_first_party_byte_census_115 -v
(cd "$e" && sha256sum -c MANIFEST.sha256)
```
