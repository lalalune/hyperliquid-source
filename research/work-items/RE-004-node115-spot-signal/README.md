# RE-004 #3908 — What does spot removal append after conversion?

Component assets, Linux x86-64 node #115, research base 32a3473a57.
Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Partial compiled comparison. No window or gate requested.

## Evidence

[Removal replay](../RE-004-node115-spot-quantity-removal-replay/) followed
364 of 750 bytes through the decision to convert. This comparison includes
the subsequent append, failure cleanup and exceptional exits. ELF VAs
[0x2d32af0,0x2d32dde), file start 0x2d31af0, FDE 0x119c4a4, CIE 0x103d604,
LSDA 0x27afe0. A .text E8/E9 scan with instruction boundary checks from
enclosing FDE starts finds calls at 0x2d2ec26, 0x2d31455, 0x2d3265b,
0x2d329a5, 0x2d34731 and 0x2d34f45. The middle two share a caller.

At 0x2d32b38 the code calls 0x2d2d020 with a copy of the 20 bytes
from RSI and the key from RDX. Dword 1 at the result base selects a
112-byte error at +16. The call at 0x2d32baa passes its copy to
0x2df6730. The code skips the append and deallocates the incoming
RCX object's buffer only if its first word is positive as signed i64.
On success it copies 112 bytes from result +8. The first word
selects 0x2a81550 for 1 or 0x2a80cb0 otherwise. Both get the remaining
104 bytes by reference and metadata at incoming R8 +144.

The append uses incoming R9 as a vector. The first memcpy at 0x2d32d45
moves 144 bytes to stack +0x208. If length equals capacity, 0x2d32d6b
calls through 0x64e4f88 (RELATIVE to 0x5962310). At 0x2d32d71..0x2d32d96
the destination is the reloaded pointer plus 712 times the old length.
The second memcpy copies 712 bytes from stack +0x200. Length increases
only after that call. These offsets are relative to the new vector element.

| Bytes | Source |
| --- | --- |
| 0..8 | u64 tag 4 at 0x2d32d53 |
| 8..128 | converter output at stack +0x88 |
| 128..152 | incoming RCX object, 24 bytes |
| 152..160 | original key |
| 160..172 | 12 bytes at incoming R8 +96 |
| 172..192 | original 20-byte address |
| 192..712 | no value assigned by this construction |

The label “time” follows the adjacent spot quantity replays. A reason
enum with a String variant explains the capacity test. Its exact variants,
the wider event type and even which converter output bytes are initialized
remain unknown. A copy of storage does not establish validity of its padding.

## Implementation and comparison

The MIT Rust model in `harness/l1/src/lib.rs` isolates the caller. The
outlined removal, conversion and drop probes preserve call, ownership and
unwind boundaries. Their bodies are excluded. The standalone workspace
uses the vendored allocator pins of RE-004-node115-pair-indices. Its
comparator also supplied the direct caller scan. No original Cargo graph
is inferred. An Option<String> model produced a single niche comparison.
Multiple empty variants reproduce the sign test. Taking the time value
before conversion changed the 742-byte candidate to 748 bytes.

Two fresh ThinLTO builds agree. **112 equal raw positions out of 750**
when compared at identical offsets, counting missing bytes as differences.
No masks or shifted comparison for that metric. The 748-byte STT_FUNC
is not relocation-qualified. Both full instruction streams have 137
instructions. The object exchanges r13 and r15 in the working region.
Addressing through r13 in the target costs an extra byte on each of two
address reads. The 112-byte row copy is scheduled differently. The
object also writes time and user after the detail memcpy instead of before.

The additional static check in `compare.py` compares branch destinations
by instruction index, accounts for that register exchange between setup
and last use, and checks all 12 call opcodes, destination addresses and
object relocation roles (PLT32 or GOTPCREL, -4). Within the two reordered
regions it propagates distinct byte labels through register and stack
copies and checks exact source intervals, destinations and write sets.
It assumes stable, valid, disjoint inputs and ordinary non-unwinding
memcpy. It checks the same ordered landing pad and action choices at
calls, including the event drop on failed growth and panic during cleanup.
The first memcpy moves from instruction 101 to 93, both with no pad.
CFI after augmentation differs by a two-byte PC advance delta at the
epilogue. Linked CIE personality, LSDA placement, allocator and drop
implementations, callee contents, indirect callers and whole ELF identity
remain open. No vtable operand occurs in this caller.

## Reproduce

Linux x86-64, Python 3.12, pyelftools 0.33, Capstone 5.0.7, rustc
1.95.0 (LLVM 22.1.2). From the checkout root, with work/ present, run

```sh
d=research/work-items/RE-004-node115-spot-signal
python3 -B "$d/compare.py" >work/spot-signal.log
cmp work/spot-signal.log "$d/offline.log"
cargo +1.95.0 test --offline --locked --manifest-path "$d/harness/Cargo.toml" -p signal_model --target-dir work/i9/tests -j5
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2d32af0 --stop-address=0x2d32dde artifacts/node/115/hl-node
make verify catalogue-check
```

`comparison.json` retains both raw bodies, hashes, difference offsets,
exact build flags, calls, xrefs, frame and exception bytes and seven
rejected single-bit corruptions. Regeneration uses compare.py --generate.
Three Rust tests cover layout, both converter routes, growth from empty
through 18 appends and four suppressed appends including empty and
allocated text. Only synthetic Rust tests execute. These support the
model independently of the static comparison. Next isolate which
ownership boundary delays the address copy past memcpy in the rebuild.
