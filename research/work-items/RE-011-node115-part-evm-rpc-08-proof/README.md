# RE-011 #3922 · Buffered JsonRpcError code on Linux x86-64 #115

Target `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf`. Boat could read the
origin/main catalogue tree at `1ea8993f74015a72e62f4db038bac89fd5754044`
but could not traverse the mirror history during sync. Neither catalogue
showed this decoder covered. No registry or gate changes.

## Evidence

Change types: non-ui

Proof of change: The earlier field-identifier-expecting-identity/error-code
packet checked conversion semantics and linked the i32 writer. Here the
conversion itself matches one complete FDE [0x1705900,0x17059d4).
Candidate for coordinator review as a shared Serde dependency used by
evm-rpc. File `linked.bin`, offset zero, length 212, source and target SHA-256
`1c72524477b876310d582ddb1be2c87178d453f8e94a9662f4087667ceb7a245`.
No masks. No first-party attribution requested.

Runtime logs: [offline.log](offline.log) records the compiler, source hash,
object references, target instructions and controls. [tests.log](tests.log)
records the independent Rust boundary test. No captured execution.

Test results: make doctor and make verify passed on the base. The original
crate passed 40 tests. The new release test exercises all eight integer
variants, four overflows and a type error. Replay from root with cached
locked dependencies, Python 3, pyelftools and Capstone 5.

```sh
p=research/work-items/RE-011-node115-part-evm-rpc-08-proof
s=src/node115-evm-rpc-field-identifier-expecting
cargo +1.95.0 test --offline --locked -j2 --manifest-path "$s/Cargo.toml" --target-dir work/08tests
cargo +1.95.0 test --offline --locked -j2 --release --manifest-path "$p/Cargo.toml" --target-dir work/r08/target
python3 "$p/verify.py" >work/08replay
cmp work/08replay "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations and implementation

The CIE specifies signed PC-relative four-byte encoding. FDE 0xcc8ff4
gives 212 bytes. Direct calls at 0x16fe9b7 and 0x16fec0f inside the
0x16fe920 visitor reach this entry. The decrement and unsigned guard
select tags 1 through 8. The 32 bytes of relative offsets at 0x47e33c
match separately. Following those destinations and both arms of conditional
branches reaches all 63 instructions with calls treated as returning.
The U64 comparison accepts equality at 2147483647. The signed wide arm
requires a successful sign-extension round trip.

The dependency-free crate tests pull in error_body.rs and error_code.rs
by path. Their prefix model stops before constructing concrete errors.
The separate MIT buffered_code.rs probe uses Serde 1.0.229 ContentRefDeserializer
and serde_json 1.0.154 Error through the packet lockfile. Fresh unlocked
resolution rejected yanked Serde, so the repository vendor directory supplied
the initial lock resolution. An exported decoder alone produced 209 bytes.
Keeping it private behind a widening caller and including a string consumer
of the shared error helper produced 212. These callers provide compilation
context only. The original source and compilation graph remain unknown.

## Comparison limits

Cargo release uses one codegen unit, checked overflow and PIE object output.
192 bytes agree before linking. GNU ld places the table, visitor, invalid_type
and GOT at measured locations. The invalid_value slot is at GOT +48 in this
build. Placing the GOT base at the slot instead gives 211 matches, differing
at offset 160. Changing jbe to jb fails at offset 66. The verifier checks
the object visitor thunk's i32 reference and target RELATIVE entries for
the writer and invalid_value. Their correspondence is inferred from usage.
The comparison link ignores unresolved symbols and is never run. Only
the code window and jump table are compared. GOT contents, vtable method
implementation, helpers, caller cleanup, other fields and whole-node
identity remain outside this result.
