# RE-001 #3906 · The zero-sized map row at 0x2814490

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 6b6b0126a8. Does the short copied-byte visitor represent an
empty map fast path and a tuple rejection path even with no row storage?

## Evidence

All addresses are ELF VAs. [empty.py](empty.py) checks calls from
0x191497d and 0x1915174 in 0x1914770 to 0x194f450, then from 0x194f97f
to 0x2814490. The outer reader loads `vkshvs` at 0x1914f85 and `hvs`
at 0x1915290. The source model for ValueState has two voter maps.
The call chain and zero-sized layout support a NoVoter key and unit
value. They do not uniquely identify either Rust type.

The complete 129-byte FDE at 0xd58204 spans [0x2814490, 0x2814511).
At 0x2814498 and 0x281449d it tests the cursor for null and equality
with the end. Both empty paths enter 0x28144a3, storing zero capacity,
a pointer value of one and two zero words. At 0x28144c8 the nonempty
arm compares the count at +16 with all ones. Its overflow branch loads
the serde_core de/value.rs 1096:17 Location and calls through 0x64df520.
Otherwise it reads one unsigned byte at 0x28144d2. The call at 0x28144d8
reaches 0x264b000. A result byte of 9 at 0x28144e1 branches to the empty
arm. Other tags copy the error and return tag 1. Reachability of tag 9
from the rejection helper is unproved.

The helper references the invalid-type formatter and an Expected vtable
at 0x6435290. Its first three words are 0, 0 and 1. Slot +24 relocates
to 0x26a13d0. The object has a corresponding R_X86_64_64 to the tuple
formatter. Both formatters reference the 17 bytes `a tuple of size 2`
(target 0x5f3f54). This distinguishes a tuple error from a direct
invalid-enum diagnostic. The byte path can reject a row before decoding
its fields.

## Implementation and comparison

[The probe](src/lib.rs) uses the repository's MIT SmallMap and the
empty NoVoter enum from RE-008-alt-state-type-decoders. The type
assertion requires a zero-sized pair. As a control, replacing unit
with alt_state_decode::Time at ten codegen units gave a 472-byte
copied-byte visitor instead of 129. The separate JSON reader at
0x2803760 is covered separately in RE-001-node115-no-voter-time-2803760.

Two clean locked builds reproduce [bodies.bin](bodies.bin) and
[census.json](census.json). One unregistered comparison, zero raw-equal
bodies, 117/129 bytes equal raw and 117/117 outside three four-byte
object relocations. The only exclusions are PLT32 at +73, PC32 at
+119 and GOTPCREL at +125, each with addend -4. All three resolved
destinations are checked. The two main FDE checks compare range,
empty augmentation and complete CFI. Neither has an LSDA.
Six single-byte changes affecting boundaries, byte access and return
logic fail comparison. Mutating each displacement passes masking but
fails destination verification.

[Offline results](offline.log) include the 114-byte rejection helper
(95 raw, 94/94 outside fields) and 25-byte formatter (21 raw, 21/21
outside fields). Neither adds registry credit. The helper's downstream
formatting and error construction, panic body, CIE, linked placement,
complete voter type and whole-component identity remain unresolved.
Next trace which vote tracker instantiates the outer ValueState.
No gate changes.

## Reproduce

From the repository root on Linux x86-64 with the locked dependencies
available offline, run the following. The script prints tool versions,
builds twice with rustc 1.95.0 and ThinLTO, and reads only ELF data.
Neither the probe nor the node is executed.

```sh
p=research/work-items/RE-001-node115-no-voter-2814490
bash "$p/check.sh" >work/no-voter.log
cmp work/no-voter.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Registry overlap

Main covers this range as `node115-xcopy-2814490`. The typed build
and tuple rejection checks add no windows or bytes to the catalogue.
