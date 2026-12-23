# RE-008 #3926 · part-consensus-18 · vote lookup output

Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Boat base 2d65fbbc2e27abef5b81df19bac953bd982b7eb6 with this change.
The std-only crate had a logical Snapshot lookup in src/lib.rs and a
selection_oracle integration test. Neither exposed independent selection
or represented output-buffer reuse. The new result_prefix test exercises
both. Existing tree/ring ordering and last-match premises from
RE-017-node115-digest-key-history-source remain unchanged.

## Observations

offline.log records five .eh_frame extents parsed from ELF, direct branch
checks and selected disassembly. At 0x2760daf the caller takes RCX from
owner+0x58. Its call through 0x64e6478 resolves via RELATIVE to 0x36ca5b0.
The latter saves RCX at stack+8 and passes that address to 0x4551810.
The explicit selector API separates this argument from the stored selector.
The caller reads the two halves at result+2 and +18 only on tag 0x1a2.

RBX holds the output pointer. The ring miss and bounds failure both reach
0x36ca6e1, writing 0x9b and zeroing bytes 8..16. At 0x36ca90a the
no-match branch goes to 0x36ca925, writing only 0x2b. Success stores
two vectors then 0x1a2. The model preserves the other bytes in a 34-byte
prefix. This does not establish full allocation size or make stale bytes
valid payload. The probe supplies an ascending key and two distinct fills.
The verifier extracts the memory destinations, widths and immediate values
from the decoded stores and maps XMM0/1 to the staged key halves. It
compares all six prefixes and rejects a redecoded in-memory displacement
mutation at 0x36ca6e6 even with the tag unchanged.

Correction to the prior diagnostic interpretation in the crate and
RE-008-node115-signer-membership-lookup: 0x37142bc passes 0x9b to
0x36dae30. It is below 0xef and subtracting 0x3d gives index 94.
Signed table entry 94 at base 0x79b9c0 leads to 0x36dafea, three pops
and ret. The caller clears EAX. Cleanup is inferred. No diagnostic call
occurs on this arm. Four direct tail jumps on other paths leave this FDE
for indexed starts 0x36db3e0 and 0x36dfe60. Other indirect arms are
unresolved here.

## Evidence

Change types: non-ui

Test results: Seven debug and seven release passes on the base plus patch.
Initial make doctor and make verify passed at 9228a69fad before Boat sync.
Full integration suite deferred to reviewer.

Proof of change: From repository root with Python 3.11+, Capstone 5.0.7,
pyelftools 0.32 and Rust 1.95.0 run

```sh
p=research/work-items/RE-008-node115-part-consensus-18-proof
d=src/node115-vote-eligibility
mkdir -p work
python3 "$p/verify.py" >work/replay18.log
diff -u "$p/offline.log" work/replay18.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fmt --manifest-path "$d/Cargo.toml" --check
cargo +1.95.0 test --locked --offline -j2 --manifest-path "$d/Cargo.toml"
cargo +1.95.0 test --locked --offline -j2 --manifest-path "$d/Cargo.toml" --release
cargo +1.95.0 clippy --offline --locked -j2 --manifest-path "$d/Cargo.toml" --all-targets -- -D warnings
```

Runtime logs: offline.log and tests.log. Only independently compiled Rust ran.
Static comparison assumes the existing candidate selection and staged key
interpretation. No claim of native execution, producer identity, atomicity,
authentication or consensus acceptance. The separate VecDeque trial using
a 56-byte row produced 285 bytes versus 283 at 0x4551810 without masks.
That helper already has catalogue credit. No new window or gate proposed.
