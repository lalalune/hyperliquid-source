# RE-005 #3912 · Validator registration and change-profile signer paths

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison against 27dfcaa4a5 and the
[registration profile](../RE-005-i3912-registration-profile/).
Can one build account for both signer paths in CValidatorAction?
This supplements the existing registrations. No additional byte credit.

## Observations

The variant writer at 0x5384ee0 calls 0x526e7f0 at 0x53850b9
after referencing signer at 0x924731. At 0x526e829 the optional
field writer compares the first byte with 1. One path advances
the pointer by one, clears a 42-byte buffer and passes lengths
42 and 20 to the indirect call at 0x526e856. The relative relocation
at 0x64e4d08 selects 0x2eabb50. The result goes to write_str at
0x526e862. The absent case writes nil, with reserve at 0x526e8c9.

At 0x53851a2 the same parent instead reaches 0x51a9130, which
calls 0x520b770 at 0x51a9337. This signer writer passes Address
and tail-jumps at 0x520b7cc to 0x52f15d0. Both uses of the hex
encoder there share the optional field's symbol and slot. The
checker follows that edge outside the lane only as an existing
dependency. It also requires both variants' unjailed calls to share
one field function. The two string fields share another.

| Start | Exclusive end | Inferred role | Raw equal | Fixed equal | Relocations |
|---|---|---|---:|---:|---:|
| 0x5384ee0 | 0x538550b | CValidatorAction | 1466 | 1451 | 32 |
| 0x5270950 | 0x52709f9 | optional NodeIp | 160 | 157 | 3 |
| 0x526f720 | 0x526f7d6 | optional string | 173 | 170 | 3 |
| 0x526ea50 | 0x526eb17 | optional commission | 190 | 187 | 3 |
| 0x526e7f0 | 0x526e8d4 | optional signer | 215 | 212 | 4 |

## Experiment

[build.py](build.py) reuses the MIT profile model and compiler in
a temporary directory. It makes Unvalidated transparent, allows
normal bool inlining in the disposable rmp-serde source and models
only the optional signer as Option<H160>. The required signer stays
CSigner(Address). The 189-byte wrapped control routes the optional
signer through serialize_newtype_struct. Its caller is byte-identical
to that of the 228-byte candidate in the relocatable object. Only
following the relocation distinguishes the two implementations.
An equivalent transparent wrapper could also work. The comparison
does not recover the original Rust declarations.

[check.py](check.py) checks actual FDE ends, STT_FUNC relocations
and their targets. It masks only the four bytes of each PC32,
PLT32 or GOTPCREL field with addend -4. It checks literal contents,
opcode and symbol roles for calls, and the shared dynamic slot.
Two builds reproduce 2,204/2,357 raw bytes, 2,177/2,177 fixed bytes
and 58 equal frame rows. Each individual target byte XOR and both
one-byte extent changes fail. The same objects pass the previous
profile, address, growth and IPv4 comparisons against the preserved
compiler excerpts. [Raw output](offline.log) gives object body
hashes, per-field offsets, symbols and the negative results.

Leaving the generic newtype opaque gives 1,572 bytes at the parent.
Forcing serialize_bool out of line gives 1,698. Even with a qualifying
parent, 0x526e320 and 0x5271e30 remain 157/160 and 210/222.
Their marker conversion precedes the capacity test in the build.
The target checks capacity first. No claim covers these two helpers,
final link placement, the transitive allocator or unwinder, or
runtime behavior. No gate change.

## Reproduce

Run from the checkout root with rustc 1.95.0 and fresh output paths.

```sh
p=research/work-items/RE-005-i3912-registration-parent
python3 -B research/work-items/RE-005-i3912-liquidate-rmp/liquidate.py work/fresh27-control --build --control
for mode in raw repeat wrapped opaque forced; do
  python3 -B "$p/build.py" work/fresh27-control work/pq27-$mode "${mode/repeat/raw}"
done
python3 -B "$p/check.py" work/pq27-{raw,repeat,wrapped,opaque,forced} >work/replay27p.log
diff -u "$p/offline.log" work/replay27p.log
objdump -d -Mintel --start-address=0x5384ee0 --stop-address=0x538550b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x526e7f0 --stop-address=0x526e8d4 artifacts/node/115/hl-node
```
