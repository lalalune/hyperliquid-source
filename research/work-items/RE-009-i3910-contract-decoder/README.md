# RE-009 #3910 · Persisted contract decoder at 0x3916520

Storage on Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree b3cb0dcbab. Can a checked conversion from raw bytes
reproduce the value reader used by contract point reads and checkpoint
scans, including its error paths?

## Evidence

All addresses are ELF virtual addresses, ends exclusive. The [point read](../RE-009-node115-contract-point-value/README.md)
calls 0x3d484f0 at 0x3d488d8. The [Ec checkpoint scan](../RE-009-node115-checkpoint-hash-batches/README.md)
uses the same wrapper at 0x3d4b675. It calls 0x3916520 at 0x3d48536.
The two new comparisons use the complete FDEs below.

| Interval | FDE | Role | Equal raw | Outside RELA | LSDA |
|---|---|---|---:|---:|---|
| 0x3916520..0x3916862 | 0x1225878 | Stored code deserialization | 771/834 | 770/770 | 64 B at 0x2d39f0 |
| 0x3046600..0x30466bd | 0x11cfcec | rmp-serde custom error | 165/189 | 165/165 | 16 B at 0x29b230 |

The byte reader at 0x31a0a10 receives mode one. A failed read propagates
its payload. On success, zero length uses the default via 0x64e6c78.
Its RELATIVE addend 0x64fdfc0 has the same 16 initial bytes as the
compiler's default static. A one-byte value goes to legacy analysis.
Lengths of at least two test the leading bytes EF 01 at 0x39165e7.
Other prefixes reach legacy analysis via 0x64e6d88. For EF 01, the
comparison at 0x39166d6 requires 23 bytes before testing the prefix
again and requiring zero at byte two. Success stores tag nine at
0x39167ae. These observations concern decoding only.

Length, repeated prefix and version failures select indices 0, 1 and 2
at 0x39167c2, 0x39167c6 and 0x39167cb. The repeated prefix failure is
not expected for unchanged input. After releasing the bytes, the call
at 0x39167e3 reaches the second FDE. It looks up lengths at 0x797980
and pointers at 0x6464fd8, reserves space through 0x43bd910, copies the
message and returns tag six. [census.json](census.json) records all
three strings with their original VAs. The lengths are 28, 36 and 28.
The checker follows the three compiler ABS64 references to their actual
REVM objects and checks bytes against the corresponding target RELATIVE
addends. Swapping the two equal-length texts would fail this check.

## Implementation and comparison

[main.rs](main.rs) adapts the MIT slot checkpoint model to B256 keys
and a local Deserialize implementation. It reads Bytes, calls
Bytecode::new_raw_checked and maps the error through serde. Keeping the
monomorphized reader address observable preserves the output pointer
return. An exploratory direct-call-only build gave 831 bytes and omitted
mov rax,rbx. The [Bytes ownership study](../RE-009-node115-archive-value-ownership/README.md)
motivated testing 1.11.1. With 1.12.2 the direct-call experiment produced
716 bytes with different drop arguments. These build choices are hypotheses.
The database use supports storage allocation for the adapter. Its original
type, crate and whether it is shared elsewhere remain unknown. The
specialized error helper is dependency work.

[census.py](census.py) checks STT_FUNC sizes, branch and instruction bytes
through whole-body comparison, CIE personality 0x5cad7b0, CFI after
augmentation allowing four trailing zero padding bytes, and the exception
tables. [bodies.bin](bodies.bin) holds the two compiler bodies before
placement. Only 16 and six disjoint four-byte ELF RELA fields with
addend -4 are placed. Each uses a checked role, instruction form and
destination. The linked addresses are inputs, so this is relocation-qualified
evidence. Entry shift, truncation, every single-byte low-bit flip,
destination shifts and shifted LSDA and message reads are negative controls.

Both builds also check the already credited wrapper at 0x3d484f0
(338/393 raw, 333/333 outside 15 fields) and cleanup at 0x38fe850
(140/180 raw, 140/140 outside ten). The caller's own object resolves
both local drop references at +0x31d and +0x330 to the same ArcInner
of BytecodeInner. Another CGU has a private copy. Neither that copy
nor the existing windows earn additional credit.

## Reproduce

Linux x86-64, rustc 1.95.0, GNU nm 2.42, libclang, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. [build.sh](build.sh) uses the
table-delete probe and its RocksDB bindings. Cargo selects bytes 1.11.1
offline and checks the resulting lock digest. Checkpoint-hash supplies
locked Rayon and node115-abci support. The probe uses ThinLTO, opt-level
3, overflow checks and eight codegen units. Generated bindings warn.
Unresolved FFI references are allowed. No linked probe or capture runs.

```sh
set -eu
p=research/work-items/RE-009-i3910-contract-decoder
for i in c d; do
    bash "$p/build.sh" work/cd26$i >work/buildcd26$i.log 2>&1
    python3 -B "$p/census.py" work/cd26$i >work/replay26$i.log
    cmp "$p/offline.log" work/replay26$i.log
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The separate reconstruction tests use
`cargo +1.95.0 test --offline --locked -j4 --manifest-path src/node115-db/checkpoint-hash/Cargo.toml --lib`.
Eight passed, including EF 01 lengths 22 through 24, bad version,
truncated input and row-fold boundaries. They exercise the repository
model with its own lock. They do not test the capture. [NOTICES](NOTICES)
retains the license texts for REVM bytecode, rmp-serde and bytes.

Initial recording used --write and registration uses --register.
[offline.log](offline.log) records the static comparison. The scan
is 1934 versus 1918 bytes, the same-build MessagePack visitor 2125
versus 2137, and [legacy analysis](../RE-002-node115-tokio-revm-legacy-probe/README.md)
1347 versus 1346. Complete unequal compiler bodies are retained without
aligned scores. The visitor has independent prior credit. Remaining
unknowns include dynamic byte-buffer vtables, helper identity beyond
checked endpoints, final linking and whole-component coverage. No gate
change. Next compare the legacy helper under a two-unit REVM build.
