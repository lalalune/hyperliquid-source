# RE-008 #3926 · Shared validator byte counter construction at 0x595e810

Consensus, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 8601f561946621fd1df781ba9520b7454db3a17d. Static analysis only.

## Evidence

What does the 536-byte allocation shared by the two validator byte counters
contain? The [previous build](../RE-008-i3926-validator-bytes-595f2e0/)
matched the caller but gave 1064 bytes for the constructor. Here the same
build reproduces the 418-byte caller outside its fields and binds both
literal names. At ELF VAs 0x595f38c and 0x595f3da its calls to the same
symbol correspond to consensus_validator_tx_bytes and
consensus_validator_non_tx_bytes respectively. The earlier packet traces
this caller back to two server paths via slot 0x64e7498. This is caller
evidence for the allocation, without a separate source-line identification.

The complete [0x595e810,0x595ebfe) FDE and [instruction log](offline.log)
show four successive uses of a TLS pair. On the initialized path the
first word advances four times with wrapping arithmetic. The second word
is unchanged. The pairs land at allocation offsets 0x160, 0x1a8, 0x1d8 and
0x208 after the same 32-byte empty table header. The header at 0x64b6f18
has a RELATIVE pointer to sixteen ff bytes at 0x450150, then three zero
words. The checker follows this reference in the object and both ELFs.
All four cold calls go to 0x4e39080. Its 83 bytes match outside the
call to 0x5c9fdb0 corresponding to std's Linux getrandom helper.

The allocation starts at rsp+0xe0 before the copy. The first two words
are one, followed by a zero byte at +0x10, one at +0x18 and the f64
encoding of 0.2 at +0x20. The name is at +0x28. The absent values at
+0x40 and +0x90 have the high bit set. At +0x170 and +0x178 the stored
values are 10000 and 3153600. At +0x180 the callback points to 0x59450a0
whose three bytes clear eax and return. At 0x595ea5f the request is for
0x218 bytes. Success copies that many bytes through memcpy. On null,
0x595ea98 passes alignment 8 and size 0x218 to the allocation error path.

## Implementation and comparison

[create.rs](create.rs) models the four tables as HashMaps using independent
RandomState constructors. Moving the name into a local after the second
table keeps it live across the next two initialization points. The generated
landing pads distinguish failure before and after that move. The timer
interpretation, field names, key types and callback signature are hypotheses.
[base.rs](base.rs) flattens the MIT notify-owner and validator-bytes layouts,
retaining the latter's pending record, writer and name offsets. The allocator
adapter is from the batch 23 consensus harness. The locked node115-base crate
supplies DailyLiner. Neither the target nor the inspection link is run.

Two fresh Rust 1.95.0 ThinLTO builds give identical [object bytes](bodies.bin)
and [comparison records](census.json). One selected FDE has 901/1006 raw
equal bytes, 883/883 equal outside 30 four-byte RELA fields plus three
bytes of linker TLS relaxation. The checker requires the linked change
from 4c8b2d to 49c7c5 for r13, with the target TLS displacement -0x450
instead of the probe's -0x28. Remaining PC32, PLT32 and GOTPCREL fields
use the recorded effective destinations and signed displacement from
the field end. Upper table loads have addend 12. All others have -4.
Placement gives all 1006 bytes. CIE, CFA and LSDA including all ten
call-site entries agree for both the object and the inspection link.

The support crate uses one codegen unit, retained dead code and a low
cold-call inline threshold to preserve the lazy initializer. A likely
branch weight of 4000 in this crate puts the allocation error ahead of
the TLS slow paths. With 2000 in both crates the allocation error follows
all four slow calls and the constructor occupies 1010 bytes. These are
probe settings. Original flags remain unknown. The checker also rejects
a one-bit mutation at each byte and both one-byte extent changes.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0, use fresh directories. Initial capture
used --record. Build flags and the offline dependency lock are in build.sh
and src/node115-base/Cargo.lock.

```sh
set -eu
p=research/work-items/RE-008-i3926-validator-create-595e810
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in 1 2; do
    d=work/validator-create-595e810-$n
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" >"$d/replay.log"
    cmp "$p/offline.log" "$d/replay.log"
done
```

## Limits

Supporting comparisons receive no new credit. Pending cleanup 0x594aee0,
three table drops and the initializer agree outside their individual
call fields. The 0x4ecfb90 frame has padding differences. The callback
is raw equal, too small to establish unique ownership. The allocation
cleanup call at 0x595ebeb reaches 0x594e400. Flattening changes Rust drop
order and gives 221/439 bytes for that cleanup. The prior separate local
build matches its body. A joint reconstruction still needs to preserve
both move scheduling and drop order. The probe link tolerates unresolved
allocator symbols. TLS layout, final symbol placement, underlying allocator
and random source, complete callback types and whole-component identity
remain open. No gate change. Next test a nested owner with the same
initialization ordering and compare both constructor and allocation cleanup.
