# RE-002 #11388 · Compiled nested fee-history drop glue

evm-rpc / reth-rpc-eth-types, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base a8195a3937be0bd706bc730dba57bb49ac9af14a. MIT probe and replay.

## Reproduce

From repository root with work/ present, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 on Linux x86-64, run

```sh
d=research/work-items/RE-002-i11388-fee-history-drop-inlining/nested-drop-build
python3 "$d/replay.py" >work/11388build2
cmp work/11388build2 "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

The sibling dynamic-release replay rechecks the target digest, FDEs,
dispatch, ELF relocations and event traces. Poll calls 0x2a200bc and
0x2a21138 enter 0x29ef330. Tail jumps 0x29ef37b and 0x29ef478 reach
the complete ELF VA interval [0x29f1c10,0x29f1cf2), FDE 0x11672dc.
[Raw comparison](offline.log) includes both bodies and all target
instructions. The probe is object-only. Its allocator refuses allocation
and models only release. No captured code runs.

## Implementation and comparison

Earlier event models stopped short of compiling the selector and cleanup
together. probe.rs uses Rust drop_in_place on a candidate enum with
callback handle, optional string and boxed error. rustc --edition=2021
-O --emit=obj produces a 193-byte release with outlined box cleanup.
Adding -Cllvm-args=-inline-cold-callsite-threshold=1000 gives 224 bytes,
identical across two builds including relocation records and LSDA.
The flag is experimental and does not identify target build settings.

Same-offset raw equality is 86/226 with no masks. The full instruction
comparison accounts for the following differences.

* After TEST RSI,RSI clears OF, source +0x54 JLE tests ZF or SF.
  Target +0x54 JS and +0x56 JE test the same cases in sequence and
  reach +0x1e. This shifts subsequent offsets by two. Branches at
  source +0xc and +0x83 cross the difference and retain their destinations
  under that mapping. Other internal instruction bytes agree.
* Four disp32 fields at source +0x63, +0xa7, +0xd4 and +0xdc have
  addend -4. The three GOTPCREL sites map to slot 0x64df4a0, relative
  relocation to 0x635de30. _rjem_sdallocx is a candidate role. The
  PLT32 call reaches 0x63f0a50, bound to _Unwind_Resume. Cleanup LSDA
  covers source +0x77..+0x7c with pad +0xab, versus target +0x79..+0x7e
  with pad +0xad. The log preserves the actual fields without patching.

## Results and limitations

Assigning the sole boxed variant 37 or 49 separately gives identical
code, relocation rows and exception table. Including both yields 243
bytes. This matters because outer tag 3 can pass word 49. Neither
single-variant probe licenses treating both values as valid Rust variants.
No source type identity follows. Six code mutations, a missing relocation
and a changed landing pad fail. No relocation-only registration or
gate requested. Allocator body, dynamic types, CFI identity, full
8,013-byte poll and integration remain unresolved. Next trace constructors
feeding tag 3 to constrain the nested discriminant domain.
