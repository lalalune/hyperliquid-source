# RE-011 #3918 · Signed, system and destination byte errors

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `69bba5c980`. This packet covers the evm TransactionSignedWire and SystemTxWire
visitors and a shared dependency used by three readers in
RE-011-evm-tx-seq-17ff280. No gate change.

## Evidence

The following half-open ELF VA ranges are complete FDEs. Each row uses a
whole post-ThinLTO STT_FUNC from two independent builds.

| Function | Extent | E8 calls to entry | Raw | Outside relocations |
|---|---|---|---:|---:|
| TransactionSignedWire byte sequence | 0x18083c0..0x1808527 | 0x1a2ec5c | 308/359 | 307/307 |
| SystemTxWire byte sequence | 0x183ae60..0x183af3e | 0x1be3604 | 183/222 | 182/182 |
| TransactionSignedWire with derived enum | 0x2f8cc50..0x2f8ce99 | 0x306eecc | 542/585 | 541/541 |
| TxKind from u8 | 0x26e5f50..0x26e605f | 0x17fe2ba, 0x17fec91, 0x17ff129 | 252/271 | 251/251 |

At 0x18083fc the signed reader passes the first byte to 0x298efd0,
the registered Alloy signature decoder. The result byte at stack offset
0xd0 selects the error copy on tag 2. After checking for exhaustion and
count overflow, the next byte reaches the same enum rejection as the
system reader. This explains the diagnostic at 0x641d150 and calls to
invalid_length with zero or one. The existing harness gave 362 bytes with
the inlined enum rejection. Outlining its signature decoder gave 360 bytes
with an indirect call. The 359-byte model separates the human-readable
record decoder and constructs the invalid-v error eagerly. These are
source hypotheses based on the call to 0x22af890 at 0x298efe5 and the
construction and release at 0x298f0dc and 0x298f0e4. The local signature
helper has 403 bytes against 388 in the target. Its candidate bytes remain
in the report. This helper receives no credit.

The other signed visitor at 0x2f8cc50 calls 0x3d43350 at 0x2f8cc8d for
the signature. Again the candidate helper is 403 bytes against 388.
Restoring the derived TransactionWire decoder leaves a direct call at
0x2f8cd8a to 0x44f14e0. The 133-byte callee matches outside relocations.
At 0x2f8cda8 the reader compares the result to a 16-byte constant at
0x4507f0 (05 followed by fifteen zeros). Equality selects error propagation.
The alternative copies 176 bytes via the memcpy import at 0x64df508.
These are separate calling sites and distinct FDEs. The two builds do
not demonstrate that both code generation choices coexist in one link.

At 0x183ae6b a null or exhausted iterator reaches the invalid-length call
at 0x183ae8d with index zero. Its descriptor at 0x641eef0 names
`struct SystemTxWire with 3 elements`. A nonempty iterator checks the count
at 0x183ae97 for overflow, then zero-extends the first byte. The formatting
callback at 0x22f5c20, reached through 0x642cc58, names
`enum TransactionWire`. This path rejects an unsigned integer for the enum.
No receipt or sender is read. The remaining fields follow the existing MIT
RE-008-alt-state-type-decoders EVM model and are unconfirmed here.

The three earlier readers agreed outside relocations using Option<Address>.
That build's 114-byte option helper failed against the 271-byte target.
The latter formats an unexpected unsigned value too, but the vtable at
0x6436e70 names `option` through 0x26a1410. The call at 0x26e5fc8 returns
into temporary storage. At 0x26e5fe9 and 0x26e5fee the code tests result
and option tags before returning a converted value or propagating the error.
A separate TxKind decoder matching directly on the option reproduces this
body. Binding the option to an intermediate local produced 301 bytes.
The interpretation as Alloy destination conversion is inferred from these
three callers, the data and compiled comparison. It receives vendored-crates
credit only. The prior reader bodies are not counted again.

## Implementation and limits

`reader.patch` adapts the existing RE-011-alt-evm-decoders harness in a
fresh directory. It exposes Serde's default unsigned-byte rejection in
the enum and option visitors for inlining, and keeps the TxKind conversion
out of line. The log, receipt and system declarations come from
RE-008-alt-state-type-decoders/harness/evm/l/src/node.rs. No captured
program runs. The model covers four specialized error paths. It does not
demonstrate valid transaction decoding or prove the original source.

`census.json` records complete extents, raw differences, object and target
bindings, data, helper checks and unwind instructions. `bodies.bin` is
unmodified compiler output. Of 1,437 bytes, 1,285 agree raw and all 1,281 outside relocation fields agree.
All 39 masks are four-byte PC32, PLT32 or
GOTPCREL fields with addend -4. All four FDE instruction streams agree. None
has LSDA. Direct formatting helpers, expected-type callbacks, full format
bytes, Location and vtable slots are checked. The callback and helper
comparisons add no windows. Local GOT destinations resolve to FDE starts. The external memcpy slot
is checked against its GLOB_DAT symbol.
Linker placement, transitive helper closure, CIE and component denominator
remain open. Next, test whether the signature representation can reproduce
0x298efd0 and its inner call in this same build.

## Replay

Linux x86-64, rustc 1.95.0, Python 3 with pyelftools and patch. The existing
Cargo.lock must be cached. Release uses ThinLTO, optimization 3 and checked
overflow. From the repository root use fresh output directories.

```sh
p=research/work-items/RE-011-evm-system-seq-183ae60
out=$(mktemp -d work/system-seq.XXXXXXXX)
for pass in a b; do
    bash "$p/build.sh" "$out/$pass"
    bash "$p/build.sh" "$out/$pass-derived" derived
    python3 -B "$p/census.py" "$out/$pass/target/release/deps" "$out/$pass-derived/target/release/deps"
    python3 -B "$p/negative.py" "$out/$pass/target/release/deps" "$out/$pass-derived/target/release/deps"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The first capture used `--write`. The registry command is
`python3 -B "$p/register.py"` followed by `make catalogue` with the
packet staged. See `offline.log` for both replays. The comparator rejects
truncation, shifted bounds, opcode changes and omitted masks. The additional
94 in-memory changes per build pair cover caller offsets, operand fields, data,
helper entries and boundary bytes.
