# RE-009 #3923 · ABCI pending receipt collection at 0x231bf90

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses, base e63905d80d. Static offline evidence.
One new 291-byte rust-alloc dependency window in abci. No gate change.

## What connects the queue to the first output vector?

The [cutoff probe](../RE-010-node115-router-callers/pending-cutoff/README.md)
identified the call chain. The [stream probe](../RE-010-node115-stream-action-caller/README.md)
rebuilt the fold using extend. The intermediate function takes ownership
of an iterator and returns a fresh vector. [pending.rs](pending.rs) uses
collect on the same receipt closure to reproduce this missing function.

In [0x2d23610,0x2d2561c), 0x2d237ad passes exchange +0x40c0 and a copy
of the 12 bytes at +0x60 to the extractor through slot 0x64e4f00
(RELATIVE to 0x3bed8a0). Its three result words at rsp+0x30 are
rearranged at 0x2d237dd into five words. The first two both hold the
data pointer. Then come capacity, data pointer + 328 times length,
and the exchange pointer. 0x2d23819 calls 0x231bf90 with that record
in rsi and rsp+0x2a8 in rdi. On the normal return path 0x2d24f11
copies the three words at +0x2a8 into the first 24 bytes of the
destination saved at rsp+0x260. The cleanup at 0x2d255d1 passes the
same +0x2a8 to 0x2dfb1e0. These are checked instruction sequences,
assuming fixed stack slots and no intervening alias writes.

The compiled SpecFromIterNested spans [0x231bf90,0x231c0b3).
It subtracts current from end, shifts right by three, then uses
two multipliers modulo 2^64. For a valid span of 328n bytes the
shift gives 41n. Multiplication by 0x8f9c18f9c18f9c19 recovers n
and multiplication by 0xf3831f3831f38328 gives 360n. The unsigned
comparison at 0x231bfc5 accepts through 0x749f49f49f49f498 bytes
of input. One more row would take the output beyond isize::MAX.
Overflow goes to handle_error with alignment zero. The null
allocation path supplies alignment eight. Empty input skips the
allocator and uses dangling pointer 8. The initial output length is
zero and the fold receives its address, the current count, the new
data pointer and the captured exchange. On return the collector
loads the updated length from rsp+0x18.

## Compiled evidence

[compiled.json](compiled.json) retains source bytes, ELF offsets,
target hashes, raw differences, symbols, object relocation fields,
expected destinations, unwind records, controls and caller bytes.
[body.bin](body.bin) is only the unplaced 291-byte compiler output.
The verifier follows the actual collector relocation symbols to the
fold and both cleanups. The matching profiles are separate.

| VA | Role | Codegen units | Raw | Outside RELA | LSDA bytes |
|---|---|---:|---:|---:|---:|
| 0x231bf90 | collect pending rows | 5 | 265/291 | 263/263 | 36 |
| 0x28291e0 | input iterator drop | 5 | 170/194 | 170/170 | 28 |
| 0x27048a0 | receipt fold | 16 | 1387/1455 | 1379/1379 | 64 |
| 0x2312100 | partial output drop | 1 | 177/209 | 177/177 | 28 |
| 0x2dfb1e0 | caller output drop | 1 | 177/209 | 177/177 | 28 |

Only the collector was missing. Its 127 equal-size FDE starts
yield one hit outside its relocation fields. Its FDE is 0x10f6880
and its exception table starts at 0x20ef5c. All seven references are
four-byte GOTPCREL or PLT32 fields with addend −4. In order they
resolve to 0x64df498 → 0x141e264, 0x64df480 → 0x6355830,
0x27048a0, 0x2312100, 0x28291e0, 0x63f0a50 and
0x64df4c0 → 0x1680cab. Placing each reference from the symbol
assignments gives the full native text. For all five comparisons
the frame programs agree after addressing and trailing zero padding
(four extra zero bytes for 0x28291e0). All 184 LSDA bytes agree.
All 48 placements and five opcode changes are tested individually.
The two output drops reuse one compiler body with identical
destinations. Neither receives additional credit.

## Reproduce

From repository root, Linux x86-64, Python 3.12, Capstone 5.0.7,
rustc 1.95.0 LLVM 22.1.2. If absent locally, fetch the locked
dependencies of the prior MIT stream probe first.

~~~sh
S=research/work-items/RE-010-node115-stream-action-caller
cargo +1.95.0 fetch --locked --manifest-path "$S/harness/Cargo.toml"
D=research/work-items/RE-009-node115-abci-pending-receipts
python3 -B "$D/verify.py" >work/replay15.log
cmp work/replay15.log "$D/offline.log"
(cd "$D" && sha256sum -c MANIFEST.sha256)
~~~

[verify.py](verify.py) builds the locked probe dependencies offline
with four jobs. It substitutes pending.rs and the collect caller for
the extend method and caller in a temporary copy of the stream probe,
retaining Vec::try_reserve_exact as another allocation user.
It uses ThinLTO at five and sixteen units. The separate
[output probe](../RE-009-node115-abci-round-outcome-map/probe/outcomes.rs)
uses one unit without LTO. All profiles run twice with opt-level 3,
overflow checks enabled and object emission only. The four caller
mutations change stride, collector destination, result length offset
and cleanup destination. [offline.log](offline.log) reports the boundary for
eight arithmetic cases stored in compiled.json,
including both sides of the output overflow boundary.

## Limits

The five-unit fold is 1439 bytes and the sixteen-unit collector
is 285 bytes. Both stream builds emit a 194-byte output drop
against 209. The separate drop probe uses an opaque 240-byte head
and a different outcome model. The common 360-byte stride and
drop offset +0xf0 constrain layout but do not identify the Rust
types. The input action drop at 0x277eab0 and the output head drop
at 0x2309b80 are different functions. Service calls, underlying
drop bodies, indirect targets beyond the checked slots, CIE and
whole-program linkage remain open. No vtable identity is claimed.
Next recover the complete receipt payload drop to test whether the
same build can retain all four collector-side functions.
