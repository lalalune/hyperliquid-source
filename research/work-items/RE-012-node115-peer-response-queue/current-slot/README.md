# RE-012 #3927 · Selected key publication and release

Node-runtime Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 5f0602f40b33d309246322c0f5dd6b06105ac3cb. Independent MIT Rust
in src/node115-peer-queue/current.rs, existing component lockfile.

## Evidence

Change types: non-ui

Proof of change: Previously draw_with ended at the popped key. The caller
stores it at state+0x108 and pairs that address with formatter 0x2cc9a70
for the length-prefixed connecting message. After normal logging and cleanup,
0x2cc4fed reloads the key before acquisition. Both lock paths converge on
0x2cc5008. The object behind state+0xe0 gets tag zero and four unchanged
bytes. At the separately reached 0x2cc62d1 only tag two is written.
The similar 0x2cc6fca uses +0xb0 and is excluded. The release paths
rejoin before testing +0x10e. Exactly one copies the local key to +0x118,
all other values store binary64 5 there. Delay is an inferred role.
No claim that every publication reaches this particular clear.

Test results: 21 tests per profile including all 256 branch values and
two successive drawn keys. Nine changed operands rejected.

Runtime logs: offline.log contains tool versions, FDE hashes, ELF VA bytes
(text file offset VA minus 4096, literal at identity offset), both slow
helper relocations and mutations. test.log omits timings. Rust models
exclusive access during the writes. It leaves synchronization, slow helper
bodies, logging and async scheduling external. No captured execution,
compiled match, masks, registration or gate request.

## Reproduce

From the repository root at this change run

~~~sh
q=research/work-items/RE-012-node115-peer-response-queue/current-slot
python3 -B "$q/check.py" | diff - "$q/offline.log"
bash "$q/../draw/test.sh" | diff - "$q/test.log"
cargo clippy --offline --locked --all-targets --manifest-path src/node115-peer-queue/Cargo.toml -- -D warnings
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Next trace the connection parameters read at 0x2cc501d.
