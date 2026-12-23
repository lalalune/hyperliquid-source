# RE-001 #3929 — Delayed action broadcaster at 0x5482ec0

Component action-wire. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 4865d1c7f5. This checks the unregistered enum writer reached
from the broadcaster field in RE-001-node115-state-reply-fields.

## Evidence

ELF virtual addresses throughout. FDE 0xf83548 covers the entire .text
interval [0x5482ec0, 0x54830b9) with no LSDA. The DelayedAction
serializer 0x4d75830 in RE-010-i3924-delayed-action-rmp-serialize
adds 0x125 to r14 at 0x4d75a80. It passes that field to 0x4e0db30
at 0x4d75a90. The field writer tail-jumps at 0x4e0db8d to this body.
This assigns the enum to the same action-wire record as the parent.
The separate field adapter keeps its existing allocation.

The payload starts at +1. The byte test against 1 at 0x5482ecc
selects two paths. Both write a one-entry map. The first writes
the overlapping immediate fragments `Broadcas` and `ster` at
0x5482f19 and 0x5482f27, loads `Address` from 0x935ee7 at 0x5482f37
and calls 0x52f15d0. The other writes `m` and `Ev` at 0x5482f9a
and 0x5482f9f and calls 0x4e2d940. The latter emits c4 20 and
copies 32 bytes in binary mode (0x4e2da0e through 0x4e2da4a).
This agrees with RE-011-evm-fixed-rmp-3d40650 and the Broadcaster
model in src/action-wire/src/rmp_signable.rs.

## Reproduce

From the repository root on Linux x86-64 with cached dependencies,
rustc 1.95.0 (59807616e, LLVM 22.1.2), Python 3.12, pyelftools 0.33,
Capstone 5.0.7 and GNU readelf 2.42, run in fresh output directories.

```sh
p=research/work-items/RE-001-node115-delayed-broadcaster
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/broad-a work/broad-b; do
    python3 -B "$p/check.py" --check "$out" >"$out.log"
    diff -u "$p/offline.log" "$out.log"
done
python3 tools/byte_window_overlaps.py
```

Initial capture used --record then --register. No execution of target
or probe. [build.sh](build.sh) uses locked RE-006 orderbook TWAP
harness dependencies and temporary copies of rmp 0.8.14 with map,
array and marker inline hints and rmp-serde 1.3.0. ThinLTO uses
opt-level 3, overflow checks, eight codegen units, import limit 100
and codegenprepare. Preliminary three and four unit probes with
public FallibleWriter gave 447 and 264 bytes.

## Comparison and limits

[broad.rs](broad.rs) derives Serialize with distinct Address and Id
payloads. [objects.bin](objects.bin) is the unchanged rustc symbol.
[records.json](records.json) retains SHA-256s, raw differences, edges,
CFI and placement records. Raw equality is 475/505. All 469 fixed
bytes match. One PC32 literal and eight PLT32 calls with addend -4
resolve to 505/505 at observed destinations. All eight decoded CFI
rows agree after PC rebasing and whitespace normalization. Replays
normalize compiler symbol suffixes. All 505 single-byte bit flips
and one truncation fail. No vtable or indirect call in this body.

Payload names and exact source types remain inferred. The Id probe
covers binary mode only. Its helper is 172 versus 511 bytes and
the newtype helper is 891 versus 219. The six reserve calls bind
to 0x5963a10 (142 bytes with zero fixed differences). No helper,
transitive data, helper unwind, final ELF or gate credit. Next
compare the address newtype specialization at 0x52f15d0.
