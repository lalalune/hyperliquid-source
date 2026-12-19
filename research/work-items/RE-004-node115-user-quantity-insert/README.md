# RE-004 #3908 · User quantity credit at 0x3bfac10

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8601f561946621fd1df781ba9520b7454db3a17d. Static comparison.
One new caller window. No gate change.

Can the [previous 684-byte candidate](../RE-004-node115-user-quantity-credit/)
reproduce the complete 682-byte function with both forms of insertion,
including the cold paths? The earlier compiler body and its negative
result remain in that packet.

## Evidence

The ELF VA range [0x3bfac10, 0x3bfaeba) is one FDE. The three decoded
calls at 0x2c01c41, 0x54effc3 and 0x54f1593 go through RELATIVE slot
0x64e7a58. The scan covers FF 15 references in .text. The verifier
reuses the earlier packet's static reader to recheck all three caller
boundaries, the callees and the diagnostic records against the ELF.

* 0x3bfac37 looks up the 20-byte key in the map at +0x550. Tag one
  bypasses admission. Otherwise +0x5e0 selects whether to call
  0x420bdc0 at 0x3bfac83. A false response skips insertion and addition.
* 0x3bfac91 constructs [0,8,0,0] at rsp+0x40. On the tree path,
  0x3bfacb7 starts a **56-byte** move from rsp+8 to rsp+0xa0.
  The call at 0x3bfacfd writes an occupied entry at rsp+0x60.
  A zero first word takes the fallback at 0x3bfae24.
  On the ring path the same rsp+0x60 holds a **56-byte row**
  with the value at +24 for 0x4548730. Both ring accesses test
  index against length before wrapping the sum of head and index.
* At 0x3bfade1 the Once state is checked before the inner entry
  lookup. Its slow path reuses rsp+0xa0. At 0x3bfae0a unsigned
  carry diverts to 0x3bfae92, which reports kind zero with
  l1/src/qtys/mod.rs line 835 column 1 before saturation. Both
  stores use 0x3bfae10 and return true. Amount units, names and
  the meaning of the initialized value remain inferences.

## Implementation and comparison

[model.sed](model.sed) adapts the MIT RE-008 map used by the previous
probe. It lets rustc choose inlining at the three entry methods.
The insertion keeps the occupied entry in an Option until the two
representations converge. Both arms supply Some. This is a codegen
choice, not a claim of another possible rejection. Removing the Option
in the same build produces 692 bytes. The caller and tests use the prior
Rust source unchanged apart from its module path. Four tests cover
miss-only admission, bypass, zero, independent keys, promotion of both
maps and overflow. The test hooks do not implement the target limiter
or alert.

Two fresh rustc 1.95.0 ThinLTO builds agree on the post-LTO STT_FUNC.
618/682 bytes match raw. All 153 instruction boundaries match.
All differences fall inside 17 four-byte ELF RELA fields. The comparator
checks kind, addend, operand and target before placing each displacement.
Both references to START+24 have addend 20. The others use -4. The
placed body is identical. Each single-bit edit of a target byte and
each one-byte destination shift is rejected. The CIE and FDE program
agree excluding record length, CIE pointer, initial PC and trailing
zero padding. Neither body needs an LSDA.

[census.json](census.json) retains raw target and control, all offsets,
symbol bindings, direct helper comparisons and both frame records.
[bodies.bin](bodies.bin) holds the unplaced compiler body. The ring
insertion matches outside its own relocations (296 B). No second credit.
Following three adapter jumps where present gives these unresolved
compiler/target lengths in bytes.

| Helper | Rebuilt | Target |
| --- | ---: | ---: |
| Outer entry 0x3cd5840 | 979 | 984 |
| Vacant tree insertion 0x3710500 | 278 | 393 |
| Inner entry 0x3cd0da0 | 979 | 995 |
| Default 0x3f14f20 | 345 | 206 |

The role bindings do not prove those helpers or their transitive calls.
The bounds text agrees. The bounds and alert Locations retain probe file
names and positions. The Once location agrees in line and column. The
initializer, vtable methods, linked data and dynamic behavior are open.
Next compare the tree split and allocation paths behind 0x3710500.

## Reproduce

Run from the checkout root. No Cargo dependencies. Only Rust tests
execute. [offline.log](offline.log) includes versions and input hashes.

```sh
p=research/work-items/RE-004-node115-user-quantity-insert
bash "$p/replay.sh" >work/credit-replay.log
cmp "$p/offline.log" work/credit-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3bfac10 --stop-address=0x3bfaeba artifacts/node/115/hl-node
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

To regenerate the evidence and the assets shard, run `bash "$p/replay.sh" --save`,
then `python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --register`
and `make catalogue`.
