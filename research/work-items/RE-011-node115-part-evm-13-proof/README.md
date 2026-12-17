# RE-011 #3918 · evm-13 · nonce rollback in #115 checkpoint suffixes

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf. Boat reported missing
history objects during automatic sync. The assigned crate and vector file
had no diff against origin/main b7afab26968638c5f50e58fd5f8796fe725a398a.
Independent MIT Rust. No captured execution.

## Scope and evidence

The existing frame::revert_account in reserve.rs returns Unsupported for
5–7. Its Account carries balance and flags only. The crosscheck in
RE-011-node115-undo-account-arms deliberately tests that contract. The
new nonce::revert_with_nonce accepts resolved NonceAccount rows, delegates
older arms to that callback and permits these three arms within the same
JournalImage::revert traversal. The new result here is integration and
mixed suffix comparison. The separate sstore-journaled implementation
and previously recorded individual arm vectors predate this work.
An initial in-place addition failed make verify because a prior packet
pins reserve.rs. That file was restored byte-for-byte. The standalone
nonce.rs module is included by tests/nonce_rollback.rs and trial.rs.
Consumers must include it explicitly alongside the existing library.

lib.rs provides tag 10 and logical erase, rehash.rs owns guard cleanup,
compact.rs and release.rs handle relocation and destruction, reserve.rs
owns the journal and frame paths. This no_std crate uses core and alloc.
The separate physical/lib.rs and remove.rs use hashbrown 0.17.2 and
foldhash 0.2.0 for transient maps. Its slot_reserve test and the separate
comparison/log_drop.rs probe supply no nonce state. No dependency changes.

## Observations

offline.log contains original ELF VAs, bytes and xrefs. Text file offsets
subtract 4096. The table and unwind records use VA as file offset. Check
the PC-relative FDE initial locations and ranges directly, then decode
all three bodies linearly with Capstone. Only selected edges are traced.
The owner stores the shorter length at 0x2971159 before walking backwards
in 88-byte steps. The load at 0x2971195 uses RELATIVE slot 0x64e6d68
for call 0x29711f7. Signed table words at 0x942248 + 4*tag select the
three paths logged from dispatcher 0x5be3400. Each passes record bytes
1..21 to 0x5be2230. Null branches to a distinct failure site before stores.

* Tag 5 copies the little-endian qword at +24 to lookup result +104.
* Tag 6 compares +104 to one then adds minus one with carry. Zero stays
  zero and every other unsigned value loses one.
* Tag 7 ANDs +140 with record byte 21 XOR 127, then zeros +104.

Nonce and flags are inferred names. The failure projection returns the
missing address and retains newer effects. No native panic, account hash
lookup, producer validity, tag 11 ownership or machine identity claim.
Next connect code-reference release on tag 11. No gate or new registration.
The five supplied leads lack exact start entries in the inspected main
catalogue. Existing seeded-entry-i3918/body.json is a coordinator lead
for 0x5be1e70, not new credit. A preliminary Drain<[u64;11]> drop probe
at 0x29e1c30 found an already registered helper (node115-revm-w18-29e1c30).

## Replay and controls

From repository root, with work/ present. Tool versions in offline.log.
The verifier compiles the live five crate units, nonce.rs and trial.rs using
rustc +1.95.0 --edition=2024 -O, then repeats with a wrapping mutation.
Only the local trial runs. No masks. The 600 selected prior vectors
(SHA-256 pinned in verify.py) project nonce, flags and missing outcomes
for the addressed row. Synthetic decoys and balances check isolation.
43,008 additional suffixes use [6,5,6,7,0], seven cuts including past
end, six lookup configurations, four saved words and 256 mask bytes.
Values beyond boolean inputs are instruction-level controls. Expected
effects use decoded CMP/ADC and XOR immediates. Both a swapped table
and the compiled wrapping mutation are rejected. tests.log retains
focused Cargo output. Integration owns the full suite.

```sh
p=research/work-items/RE-011-node115-part-evm-13-proof
s=src/node115-transient-rollback-branches
make doctor
make verify
python3 "$p/verify.py" >work/replay13
cmp work/replay13 "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
export CARGO_TARGET_DIR="$PWD/work/tests13"
for d in "$s" "$s/physical" research/work-items/RE-011-node115-undo-account-arms/crosscheck
do
  cargo +1.95.0 test -j2 --release --offline --locked --manifest-path "$d/Cargo.toml" -- --test-threads=1
done
cargo +1.95.0 fmt --manifest-path "$s/Cargo.toml" --check
cargo +1.95.0 clippy -j2 --locked --offline --manifest-path "$s/Cargo.toml" --all-targets -- -D warnings
```
