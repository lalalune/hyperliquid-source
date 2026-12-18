# RE-008 #3928 · EpochState from the MessagePack byte sequence

Staking, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b911b79cf6. Static ELF virtual addresses with exclusive ends.

Which visitor handles a byte buffer presented as a sequence to EpochState?
The [MessagePack action readers](../RE-002-node115-elf-rmp-action-readers/)
identify the two 6,004-byte any_inner callers. Their model names a
SeqDeserializer of copied bytes at relocation offset 3074. This packet
rebuilds the function reached by that call and resolves its diagnostic.

## Evidence

| Caller and E8 site | Complete FDE range | Equal raw | Outside fields | Placed |
|---|---|---:|---:|---:|
| 0x1a44d90 at 0x1a45991 | 0x1802e30..0x180309e | 549/622 | 542/542 | 622/622 |
| 0x3056840 at 0x3057441 | 0x2f87300..0x2f8756e | 546/622 | 542/542 | 622/622 |

A null or exhausted cursor goes to 0x1802e52. The call to invalid_length
uses zero and the exact 33 bytes `struct EpochState with 2 elements`
through 0x641d070. The Expected vtable at 0x641ce90 holds size 16,
alignment 8 and the 23-byte fmt function at 0x5c4f180. Its complete body
agrees raw. The second copy has separate descriptors with the same method.

0x1802ea8 calls 0x2726270 for the first byte. A reported error returns
before the next field. The success continuation calls 0x269f010 for a
second byte if available. At 0x1802f49 the fallback is 0xf6401a with
zero time words, consistent with chrono's default NaiveDateTime. The
output offsets are +32 and +36. Cleanup distinguishes the tree sentinel
from ring storage, with a 104-byte stride at 0x1802ffb and 0x180301e.
The three ring slice calls resolve to 0x24aa0d0, including the unwind
edge. Both checked cursor increments use the same serde_core Location
at 0x642e2b8, value.rs line 1096 column 17. Only the suffix and coordinates
agree with the object. The vendor path lengths differ.

The model uses the [staking decoder](../RE-008-alt-staking-decoders/)
map and fixed-width readers. The [epoch writer](../RE-008-i3928-staking-validator-rmp/)
supports a 32-byte key with a 72-byte value. This replaces the earlier
decoder harness's 20-byte outer key in this probe. The inner u64 is a
layout witness. The byte visitor alone cannot identify every inner
type. In particular the map visitor can reject a single u8. Generated
success and cleanup branches give no proof that a particular buffer
can reach them. This is separate from decoding a normal MessagePack array.

## Reproduce

Linux x86-64, rustc 1.95.0, pyelftools 0.33, Capstone 5.0.7, from the
repository root. Use three fresh output directories under work/. The
build reuses the locked action-reader harness and its allocator interface.
It substitutes the staking module in the temporary types crate. No final
link or probe or node execution. Cargo runs offline. The vendored chrono
bench cfg warning is expected.

~~~sh
p=research/work-items/RE-008-staking-epoch-bytes
bash "$p/build.sh" work/epoch-a
bash "$p/build.sh" work/epoch-b
bash "$p/build.sh" work/epoch-c control
python3 -B "$p/check.py" work/epoch-a work/epoch-b work/epoch-c > work/epoch-replay.log
cmp "$p/offline.log" work/epoch-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x1802e30 --stop-address=0x180309e artifacts/node/115/hl-node
~~~

The staged types/src/lib.rs SHA-256 is
`81b7d9136c55117219ca2be9b1a87a88662a5648faa5fad41d3533e5e85b9584`.
Cargo.lock SHA-256 is
`656249a0d4f48ef069a2cc1da87bb243ef7b23593f62e63a7a9eeeed7082c113`.
Default ThinLTO produces 524 bytes with an out-of-line VecDeque drop.
With import-instr-evolution-factor=0.4 on the final crate the ring
cleanup is inline and the slice drop is separate. This is a reproducing
configuration. The original flags remain unknown.

## Comparison and limits

bodies.bin keeps the unlinked STT_FUNC. census.json preserves both native
streams, the control body, and the relocation and unwind comparisons.
Mask only the four PC32, ten PLT32 and six GOTPCREL four-byte object
operands with addend -4. For each copy check destination minus four minus
field VA against the complete instruction stream. The address assignments
come from observed target operands, so this tests placement consistency.
Both builds agree on the two results. CFI (59 bytes), LSDA (76 bytes)
and CIE (32 bytes after personality placement) agree for each copy.
Checks reject either one-byte shift, truncation, omitted and misdirected
fields, every single low-bit change outside the mask, and swapped placements.

There are three hits among 32 equal-length FDEs after masking. Only the
first row is registered. The second tests a different placement, and
0x47da140 is outside this lane. To regenerate use --write on check.py,
then python3 -B "$p/register.py" and make catalogue.

Six direct or GOT helpers per copy agree outside their own relocations.
Tree drop (247 vs 1,065) and row slice drop (132 vs 308) differ.
sdallocx and _Unwind_Resume are external to the probe. Recursive
placement, full path data, linked exception tables and the staking
denominator remain open. No gate change. Next isolate the inline
delegations tree cleanup in the 104-byte row slice destructor.
