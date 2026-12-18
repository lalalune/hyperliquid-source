# RE-009 #3923 · Recursive Rayon bridges over 20-byte keys

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 33a5e25efa04a717442107d80b036111d45b2c10. Three dependency
specializations allocated to abci via the [list routes](../RE-009-abci-row-lists/README.md).
Application ownership remains open. No gate change.

## Evidence

The three recursive bodies have a common lookup, projector and
reducer. Each distinct call from a [driver](../RE-009-abci-row-driver/README.md)
enters a different cycle. ELF VAs and half-open FDEs follow.

| Driver call | Bridge | Worker | Join closure |
|---|---|---|---|
| 0x5b3dabb | 0x5b355d0..0x5b359d1 | 0x59eeea0 | 0x59e1ab0 |
| 0x5b3dd3b | 0x5b3a940..0x5b3ad41 | 0x59edf90 | 0x59deaf0 |
| 0x5b3d83b | 0x5b37760..0x5b37b61 | 0x59ee210 | 0x59e1120 |

At +0x31d each bridge calls its worker. At +0x52 the worker calls
the join closure which calls the same bridge at +0x1c3. The
[raw calls and operand records](census.json) include these four edges
per route. None of the workers or closures gets another window.

In the unsplit loop at +0x80 a 16+4 byte key is saved. At +0x9f
the bridge starts copying a 12-byte context into stack slot +0x14.
The call at +0xd5 passes state+96 and a copy of the key to 0x4716be0.
The next load tests 0x64fdaf8 even on a lookup hit. The fallback
pointer 0x64fda80 is used on null. Another key copy and a 32-bit
store of 1 immediately before the context precede the +0x132 call
to 0x4d53a50. That function repeats the lookup and default check
if r8 is zero. This bridge passes a non-null pointer.

At +0x14f the capacity-shaped word at rsp+0x168 is compared with
zero by subtracting from zero. Signed overflow ends the loop, so the
only triggering pattern is 0x8000000000000000. This is consistent
with a Rust Option niche. An initialized count equal to destination
length takes the full-consumer panic, whose landing pad calls
0x5b0b540 before 0x5b0da90. Otherwise memcpy writes 136 bytes,
the count increments and input advances 20 bytes. Split results
go to [0x5adf9c0](../RE-009-abci-row-reduce/README.md).

## Reproduce

Run at the repository root on Linux x86-64 with Python 3.12, repository
analysis dependencies, GNU readelf and rustc 1.95.0. The script uses
the locked offline node115-risk-spot-hold-reserve vendor tree
(Rayon 1.10.0, rayon-core 1.12.1, IndexMap 2.7.1), edition 2024,
opt-level 3, checked overflow, four codegen units, PIE staticlib,
ThinLTO, saved objects and LLVM inline threshold 225. No captured
binary execution.

```sh
d=research/work-items/RE-009-abci-row-bridge
rustfmt +1.95.0 --edition 2024 --check "$d/bridge.rs"
python3 -Bu "$d/verify.py" >work/row-bridge.log
cmp work/row-bridge.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x4d53a50 --stop-address=0x4d53ab5 artifacts/node/115/hl-node
```

Registration on a base without the windows uses `bash "$d/register.sh"`
and `make catalogue`.

## Implementation and comparison

The driver experiment left a 649-byte helper. [bridge.rs](bridge.rs)
models an IndexMap lookup, eager LazyLock fallback and staged
construction of the context. The probe writes the kind before passing
the parameter and never reads uninitialized memory. Restricting the
second key copy to the projector call changes the order of the final
key stores. The scratch key lives through the default check on the
first call. These are layout and lifetime hypotheses. The projector
callback, zero default and fields inside Value are stand-ins.

Two builds reproduce the [unplaced STT_FUNC](bodies.bin) and all
three results. The full equal-length FDE census returns only the
three listed hits. Zero raw-equal bodies. Raw byte agreements are
938, 939 and 938 of 1025 respectively. All 2763 bytes outside the
78 four-byte PC32, GOTPCREL and PLT32 fields agree. Two PC32
references per body have addend 116 for the +120 state word. The
others have addend -4. Placing decoded destinations reproduces
3075/3075 bytes as a consistency check. CFI and LSDA agree after
mapping rust_eh_personality to 0x5cad7b0. [Controls](offline.log)
reject a tag of 2 at unchanged size and 24-byte keys at 1031 bytes.
All 3075 one-bit changes fail placement. Only masked fields survive
the initial check, including six worker swaps rejected by the cycles.

The object reducer and both cleanup bodies qualify separately.
The messages match byte for byte and Locations agree by crate-relative
path and coordinates. The unrelocated 128-byte LazyLock image and
40-byte vtable agree, with pointer destinations recorded separately.
The initializer 0x44e9f40 and vtable methods 0x44dd1b0 and 0x44db370
remain unproved. Worker, lookup, projector and TLS bodies differ
in this build. The registry, memcpy implementation, panic paths,
linker placement and whole ELF remain open. Next compare the
initializer's written fields with the values read by 0x4d53a50.
