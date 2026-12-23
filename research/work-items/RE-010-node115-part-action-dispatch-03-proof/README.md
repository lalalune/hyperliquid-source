# RE-010 #3924 system builder approval after preflight

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested source base 0010df541247368a9c7a766b44da5b31c066b551 plus this packet and the associated system.rs and
tests/system.rs changes. Component action-dispatch, worker part-action-dispatch-03.

## Observations

The empty seed catalogue gives no boundaries. The verifier parses .eh_frame
and decodes all four selected extents linearly. offline.log contains the
selected raw instructions, static relative bindings and comparison results.
The dispatcher arm at 0x54a3b07 advances the object pointer by eight and calls
0x5520ca0. The handler saves RDX and RCX separately. After the success check at
0x5521280 it copies the original 20-byte key and loads R8 from payload +0,
with 16+4 bytes at +8 and +24 for the fourth argument to 0x55f43a0.

The unsigned jae at 0x55212d1 bypasses the gate at and above
0x0ccccccccccccccc. In particular, the error contains more than a status.
0x552141e writes 0x154 at output +16, then 0x5521424 stores the entire
offending R8 at +24 before returning outer byte 15. The other path calls the
gate at 0x55212ec. Success selects byte 14 and errors copy through +16.

Zero skips the root check and summary. Otherwise zero root count branches
to a call followed by ud2. The fourth argument supplies the lookup key.
After the summary call the signed jg requires a value above 99,999,999.
Failure writes 0x138. The writer slot resolves statically to 0x3c1a510.
Entry creation precedes the zero branch and the unsigned count > 10 check.
See ../RE-010-builder-approval-115 for tag association and
../RE-010-node115-builder-approval-source for writer map semantics.

## Implementation and limits

The single no_std library uses alloc BTreeMap with no external crate dependencies.
action-dispatch reexports it. Existing contract, adversarial_115 and emulation
tests exercise the writer, the last via a committed fixture. The new
approve_system takes the first 28 decoded payload bytes after preflight,
retains the invalid word, lazily requests a signed builder summary and calls
the existing writer. Result projects normal success/error and SystemError
exposes rejection status. Missing root panic models divergence only.

User and builder roles are inferred from argument flow and prior action evidence.
The callback supplies the summary, excluding its internals and units. No wire
decoding, preflight, live dispatcher integration, native result layout,
dynamic binding, unwind or runtime equivalence claim. No captured code run.
No normalization or compiler identity comparison. No registerable byte window
or gate change. Candidate semantic edges are 0x552141e..0x5521428 and
0x55212ec through the shared gate to the existing writer.

## Evidence

Change types: non-ui

Test results: run from repository root on Boat Linux AMD64 with Python 3.12.3,
Capstone 5.0.7, pyelftools and Rust 1.95.0.

```sh
p=research/work-items/RE-010-node115-part-action-dispatch-03-proof
s=src/node115-builder-approval
make doctor
make verify
cargo +1.95.0 test -j2 --locked --offline --manifest-path "$s/Cargo.toml"
cargo +1.95.0 test -j2 --locked --offline --manifest-path "$s/Cargo.toml" --release
cargo +1.95.0 clippy -j2 --locked --offline --manifest-path "$s/Cargo.toml" --lib --test system -- -D warnings
rustfmt +1.95.0 --edition 2021 --check "$s/system.rs" "$s/tests/system.rs" "$p/probe.rs"
python3 "$p/verify.py" > work/03-replay
cmp "$p/offline.log" work/03-replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: 11 tests per profile including three new system tests.
The verifier compiles the actual library and probe with rustc -O. The static
model reads immediates from checked instructions and combines seven fee words,
five signed summaries and five initial maps. It compares rejection payload,
logical status, lookup invocation, user existence and all builder entries.
The probe checks the lookup key separately. Three mutated instructions bypass
digest checks and must fail at their specific addresses. The first development
run exposed inconsistent synthetic key numbering for existing entries
(keys 2..10 versus 1..9 at count ten). Correcting the probe initialization
resolved it without changing library behavior. Crate-wide
`cargo +1.95.0 fmt --check --manifest-path "$s/Cargo.toml"` reports pre-existing
formatting in adversarial_115.rs:34 and emulation.rs:50. Changed files pass.
Full suite and integration deferred to reviewer.

Runtime logs: offline.log and tests.log. Sample columns are fee, summary,
count, existing flag, then status in hex, rejected word or dash, lookup flag,
user presence and last-key-byte=fee pairs. The digest covers all 175 rows.

The first make verify after adding the handler to lib.rs failed because
RE-010-node115-builder-approval-source pins the writer source digest.
Restored lib.rs unchanged. The new system.rs module imports the existing
crate and is compiled by path in the integration tests and probe. Exporting
it through the library requires coordinated changes to that earlier packet
and remains outside this submission. The library re-export alone does not
expose approve_system.
