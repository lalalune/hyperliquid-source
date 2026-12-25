# RE-011 #3918 binary storage read failures

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `9ae7a5d3aa23fde13f32d172055fca0a7260e210`. Component evm.
The Rust changes are confined to `src/node115-storage-value-decode`,
including `lib.rs`, `visitor.rs` and `tests/binary_cursor.rs`. No dependency
or lockfile changes. Static analysis only, with tests of independent Rust.

## Reproduce

Use the repository root, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33
and rustc/cargo 1.95.0 on Linux x86-64. The comparison invokes the
previous visitor replay and checks its updated output. The original
log remains tied to the base revision.

```sh
mkdir -p work/i3918
d=research/work-items/RE-001-node115-storage-value-decode
q=$d/binary-cursor-errors
python3 "$d/verify.py" >work/i3918/base.json
diff -u "$d/verification.json" work/i3918/base.json
python3 "$d/reference.py"
python3 "$q/compare.py" >work/i3918/actual
diff -u "$q/comparison.txt" work/i3918/actual
python3 "$q/controls.py" >work/i3918/negative
diff -u "$q/controls.txt" work/i3918/negative
c=src/node115-storage-value-decode
cargo +1.95.0 fmt --manifest-path "$c/Cargo.toml" -- --check
cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml"
cargo +1.95.0 test --offline --release --locked --manifest-path "$c/Cargo.toml"
cargo +1.95.0 clippy --offline --locked --manifest-path "$c/Cargo.toml" --all-targets -- -D warnings
sha256sum -c "$d/MANIFEST.sha256"
```

## Evidence

Change types: non-ui
Test results: [offline validation](tests.txt) shows nine tests per profile
including 4,716 reference cases. Parent verification reproduced exactly.
Proof of change: the base decoder loses the cursor on failure. Its visitor
only receives complete payloads. The new `read_binary` API exposes the
remaining slice and distinguishes the following cases.
Runtime logs: [target bytes and disassembly](comparison.txt),
[visitor replay](visitor-replay.txt), [expected test failures on mutations](controls.txt).

Addresses are linked ELF VAs. For the parent packet's fresh reader with
byte visitation enabled, the marker dispatch table at 0x6b0dc0 selects
0x3152172, 0x31520bd and 0x315209e for bin8, bin16 and bin32. The cursor
is a pointer at reader +16 and remaining byte count at +24. The outer
failure word is 1. The inner discriminator is at output +8.

| Input | Observed path | Remaining input | Inner tag |
| --- | --- | --- | --- |
| Empty | 0x3151eb7 to 0x3151ed8 | Empty | 0 |
| Partial length | 0x31520cf advances to end, 0x31521d7 clears count. Empty bin8 header goes directly to 0x31521e3 | Empty | 1 |
| Complete length exceeds available payload | Unsigned borrow at 0x31522e8 reaches 0x3152348 before payload cursor stores | All payload bytes | 1 |
| Complete payload of wrong width | 0x31522ee and 0x31522f2 commit the suffix before 0x3152307 calls the visitor | Suffix only | 6 |

Missing marker and partial length share the descriptor at 0x64622f0.
Its relative relocation points at 0x7930c4 with length 27 and trailing
word 37. Diagnostic::message exposes that exact inner text. Payload underflow stores
0x2500000003 instead. Rust keeps those cases distinct without exposing
native pointers. The local None result on non-binary markers is an API
boundary. It makes no claim about the native non-binary cursor.

## Implementation and comparison

The existing reader now shares header parsing with the new API. The
binary cursor tests cover seven incomplete lengths, 160 short payloads,
18 wrong-width values followed by valid frames, empty input and a marker
outside this API. No allocation depends on the untrusted declared length.
Five temporary Rust mutations each failed their designated test. The static
checks independently rejected 18 instruction mutations.

The error constructor call at 0x2f7fedf reaches 0x3046740. On normal
return the sink places three string words at +24, +8 and +16 then writes
tag 6 at +0. At the base the local enum used a niche. The compiler stored
the three fields at +16, +0 and +8 and omitted the byte tag. The new
explicit discriminants produce the exact 29 bytes at 0x30467a3..0x30467c0
at source offset 0x6e, without masks. The prior [render section](before.hex)
comes from object SHA-256
`41f780c663656fac487aa85305775be4bb05e390d2f535d811fa08e9769ddbbb`.
To re-extract on the base revision, use the previous packet's rustc command
with `-o work/i3918/base.o` and read the unique ELF symbol section containing
`6render` (the renderer function), as in compare.py.

## Results and limitations

The complete sink remains unequal at 154 target bytes versus 164 before
and 168 after. The indirect targets resolve to 0x141e3a0, 0x6355830,
memcpy and 0x141e264 in call-site order. Allocation calls and the
return sequence differ. Callee implementations remain unverified. No
aligned credit or registration requested for this fragment. Two clean
builds preserve the visitor and length-helper comparisons and all their
corruption results. The previous packet's tentative registration suggestions are withdrawn.
The root window list alone omitted the dependency shard
`research/byte-windows/dep-vendored-crates-05.json`. The replay checks
all four existing placements against complete target FDEs, including
the already matched rmp-serde sink and ruint expected formatter.
The owned decoder gains failure behavior and an independently compiled
comparison. This adds zero registered bytes. Original
types, native error ownership, general marker failures and full component
identity remain unresolved. Next trace the wrapper's translation of the
inner diagnostic to the database error at 0x3d481e4.
