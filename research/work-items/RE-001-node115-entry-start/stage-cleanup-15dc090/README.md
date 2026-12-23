# RE-001 #3929 · Which cleanup does the launch stage use?

Foundation and node-runtime, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 1fb277ebe0abd4be1cc9c7eb0b95f2541a847d8f.

## Reproduce

From repository root on Linux x86-64 with Python 3.12, Capstone 5.0.7,
pyelftools 0.33, GNU readelf 2.42 and rustc 1.95.0:

```sh
d=research/work-items/RE-001-node115-entry-start/stage-cleanup-15dc090
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/replay.py" >/tmp/stage.log && diff -u "$d/offline.txt" /tmp/stage.log
```

Replays the [caller evidence](../join-fallback-15e3180/README.md) including
synthetic tests. Reads ELF statically. Builds stage.rs twice with rustc
--edition=2021 --crate-type=cdylib -O --emit=obj using the sysroot alone.
No linking or execution of this probe. Raw VA bytes, complete FDE ranges,
relocations, LSDA and object hashes are in offline.txt.

## Observation and interpretation

The two task frees at 0x146fa10 and 0x15e4ea0 pass cell+48 on the normal
and exceptional paths (+31 and +115). Their stage callees differ. Both
use tag zero to select data and metadata at +8/+16. Tag one requires
nonzero words at +8 and +16 and selects +16/+24. Other tags return.
A null metadata slot zero skips the dynamic destructor. Zero size skips
storage release. Otherwise flags are trailing zeros of alignment when
alignment exceeds size or 16, zero elsewhere. Rust assumes valid static
metadata, nonzero alignment and a live payload for the selected arm.

At 0x146dd90 the two exception regions start at +44 and +67, landing at
+125 and +127. The former jumps to the latter. Release is inline there.
At 0x15dc090 tag zero's region [+32,+37) lands at +147 and calls
0x15e7680. Tag one's [+67,+72) lands at +125 and calls 0x15e7650.
Both resume through 0x63f0a50. The previously unverified twin and its
peer use the same GOT slot 0x64df4a0, RELATIVE to 0x635de30, also used
on normal return. Dynamic destructor identity remains open.

## Independent comparison and limits

The Rust guard models exceptional ownership. Separate external release
names preserve distinct code generation for the two cleanup functions.
All three external names are assigned the same observed slot. CLEANUPS
keeps both helpers callable by address, preventing argument promotion.
It is a probe export only. Without it the compiler produced 179 bytes
and two 34-byte helpers. These are explicit placement assumptions,
without a recovered original linker map or Cargo graph.

| VA range (exclusive end) | Raw | Placed | Relocations |
|---|---:|---:|---|
| 0x15dc090..0x15dc139 | 153/169 | 169/169 | GOTPCREL +115, PLT32 +135,+143,+157,+165 |
| 0x15e7650..0x15e767b | 39/43 | 43/43 | GOTPCREL +38 |
| 0x15e7680..0x15e76ab | 39/43 | 43/43 | GOTPCREL +38 |

No masks. All 255 single-bit changes and both swapped destinations
rejected. All 17 meaningful LSDA bytes agree, excluding three compiler
padding bytes. Propose the first row as a new foundation window
(target body SHA-256 d1f4b1a26078446c3ed976a445063a299cbe89ad27614ce7f13d3ca7cb68ac29).
Annotate the existing twins only. No gate or whole-node claim.
Shared verify stopped on the unrelated exchange perp_trade_limits.rs
digest. Next check the two trailer callbacks at cell+80.
