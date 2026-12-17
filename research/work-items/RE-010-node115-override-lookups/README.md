# RE-010 · Two-hop override lookup

Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## What the target does

The first call in each of the 92 entry FDEs reaches
`0x2a8ab70..0x2a8ae55`. The resolver copies the 20-byte user and
looks it up in the exchange at +0xa18. A miss returns tag zero.
On a hit the address stored in that record becomes the second search
key. A second miss returns the first address. A second hit returns
that record's address, even if the chain continues. The successful
result is tag one followed by the 20 address bytes.

| Path | Evidence |
|---|---|
| Tree | Negating the first word overflows at 0x2a8ab9f. The tree root and height follow at +8 and +16. Search starts at node +0x7f0, count +0x8ce, children +0x8d0. The stride is 0xb8 and the address is at value +0xa0. |
| Sorted ring | Both calls, at 0x2a8ac86 and 0x2a8add2, target 0x24cd450. A successful index must also be below length. Head plus index wraps at capacity. Each row has stride 0xd0, key +0, value +0x18 and address +0xb8. |
| Fallback | At 0x2a8ae06 the first address is copied back to the stack. The conditional move at 0x2a8ae2d selects the second record's address only on a hit. |

The concrete evaluator parses both functions and models the imported
memcmp. The [vectors](vectors.tsv) contain 389 trees, 389 contiguous
rings and 348 wrapped rings. They include empty maps, misses, cycles,
longer chains and a two-level tree. The evaluator checks search keys,
results and 9,218 comparisons. It visited 179/181 resolver instructions
(the remaining two are padding) and 136/137 deque instructions. The
unvisited jump at 0x24cd5a4 follows a zero-length first slice on the
wrapped path. For the tested valid wrapped rings that slice is nonempty.

## Rebuild and limits

The [layout probe](main.rs) uses Cell to keep the input snapshot and
the final read distinct. Field names, original Rust types and interior
mutability remain inferences. The application uses the compact address
projection in [aliases.rs](../../../src/action-dispatch/src/aliases.rs).
Its [integration test](../../../src/action-dispatch/tests/override_lookup.rs)
and the independent layout probe consume the same vectors. Synthetic tree
shape in the evaluator need not match the shape Rust chooses on insertion.

Two fresh builds produce identical sections. The linker uses an explicit
LLVM inlining and loop optimization pipeline recorded in [records.json](records.json).
The complete resolver has 729 raw equal bytes. The other 12 are three
four-byte displacements, two PLT32 fields bound to the rebuilt deque symbol
and one REX_GOTPCRELX field bound to memcmp through slot 0x64dfb50.
No instruction or relaxation bytes are omitted. The rebuilt deque search
has the same digest as the previously counted dependency at
`0x24cd450..0x24cd62d`, with 457/477 raw bytes equal and five verified
memcmp references. Only the resolver gains coverage. Each of the 1,218
single-byte mutations fails either the unmasked comparison or the
destination check.

The [earlier 728-byte attempt](../RE-010-node115-dispatch-admission/records.json)
is preserved. The default link pipeline gives [738 bytes](default.hex).
A [shorter pipeline](shorter.hex) gives 741 bytes with 19 differing
unmasked bytes from the two tree loops' increment order. Only the
[matched build](rebuilt.hex) is registered. These results establish
relocation-qualified body matches. They leave whole-component identity,
linked bytes, untested state and runtime equivalence open.

## Evidence

Change types: non-ui

Test results: Linux x86-64, base 043140db1f03cf49f10d462436a5f385ad28abb3 plus working changes, rustc 1.95.0, Python 3.14.10. Both probe tests, 108 dispatch tests in debug and release, Clippy with warnings denied for the crate, seven closure and call-site tests and six catalogue and census tests passed. The secp256k1 dependency emitted seven warnings. See [validation.log](validation.log) for commands and results. The earlier repository-wide run had unrelated failures and incomplete retries.

Proof of change: [Rebuild records](records.json) bind both complete functions, the 92 first calls, the controls and relocation operands to node #115. [Input digests](inputs.sha256) identify the application and evaluator sources at validation time.

Runtime logs: [Offline output](validation.log) and [comparison](comparison.log). No captured binary was executed.

```sh
e=research/work-items/RE-010-node115-override-lookups
python3 -B "$e/verify.py"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test override_lookup --test handler_admission
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml --test override_lookup --test handler_admission
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
(cd "$e" && sha256sum -c MANIFEST.sha256)
```
