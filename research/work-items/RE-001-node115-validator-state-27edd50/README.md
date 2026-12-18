# RE-001 #3906 · Delegations validator_to_state sequence visitor

Foundation, Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository reference cd48e6e269. Which of the two nested map visitors
under Delegations reads validator state, and which row releases does it use?

## Evidence

[validators.py](validators.py) checks ELF VAs and decoded half-open FDE
ranges against the digest. The parent at 0x1efb210 loads
`user_to_delegationsstruct Delegations with 2 elements` at 0x1efb92e and
`validator_to_state` at 0x1efbc1e. Its two call paths separate as follows.

| Sites in parent | Map reader | Call | Sequence visitor |
|---|---|---|---|
| 0x1efb65e, 0x1efbb94 | 0x2d85f70 | 0x2d86061 | 0x27edd50 |
| 0x1efb5fb, 0x1efb772 | 0x2d99a30 | 0x2d99b21 | 0x2813ce0 |

At 0x27eddff the first visitor calls 0x1de7c40, a tuple reader. Its
calls at 0x1de7d9a and 0x1de7eea lead to 0x1e3e180 and 0x1f6bc20.
The latter loads `total_delegateddelegator_to_epoch_delegationstruct ValidatorState with 2 elements`
at 0x1f6c3b9. That label and the independent reader comparison below
support assigning the first path to validator_to_state. The second
path remains a control, outside this packet's comparison count.

At 0x27edec8 the cleanup loop negates the nested capacity. Overflow
(the high bit alone set) branches to the tree drop at 0x27edeb0.
Zero skips deallocation at 0x27edecd. The other path at 0x27eded2
multiplies by 16 then three for the sized free. Outer rows advance
by 64 at 0x27edeb8 and the outer free shifts capacity left by six at
0x27edeee. The duplicate key path uses 0x5f7454 and 0x2e322d0.

## Implementation and comparison

The [Rust probe](src/lib.rs) instantiates the MIT wave 5 SmallMap with
the RE-008 User and ValidatorState decoders. The model implies 64-byte
rows and 48-byte nested rows. The transparent wrapper, nominal types
and original compiler partition remain inferences. Adding a MessagePack
root in an exploratory seven-unit build produced the same 671-byte
length but 30 differences outside relocation fields, including CMP/JE
in place of NEG/JO. With JSON alone four units gave 672 bytes. Three
units reproduce the complete **[0x27edd50, 0x27edfef)** visitor.

Two clean builds agree on [bodies.bin](bodies.bin). One relocation-qualified
visitor, zero raw-equal functions. 605/671 bytes agree raw. All 603 bytes
outside 17 four-byte PC32, PLT32 and GOTPCREL fields agree. Each addend
is -4. [census.json](census.json) records exact offsets, symbols, linked
destinations, raw differences, CFI, 64 matching LSDA bytes and hashes.
Both one-byte boundary shifts, entry, stride, overflow branch and final
call mutations fail. Mutating each masked displacement separately passes
the byte check and fails destination verification.

[offline.log](offline.log) retains additional comparisons without
registration. The 3270-byte ValidatorState reader agrees on 2996 raw
bytes and 2978/2978 outside fields. The 1161-byte tuple reader refers
three times to the table at 0x6421478. Its slot +24 resolves to
0x26a13d0, matching the compiled tuple formatter. Other comparisons
cover the key reader, JSON sequence helpers, growth via 0x64e6500 and
cleanup. Both 44-byte row drops call the same destinations. Swapping
0x22fc480 and 0x2776000 fails comparison. The 219-byte vector drop at
0x2778440 calls the former.

Two equal-length helpers fail outside fields. The builder at 0x2da9a70
has 150 different bytes in 588, and the tree drop at 0x2470ac0 has
14 in 845. Custom error and peek_error have different extents (110/123
and 207/102 source/target). Next isolate the builder sort and collection
calls. Downstream data, vtables, other arms, CIE, final linking and
whole-ELF identity remain open. No gate changes.

## Reproduce

From repository root on Linux x86-64 with cached locked dependencies,
[check.sh](check.sh) logs versions and builds offline twice with rustc
1.95.0, ThinLTO, overflow checks, saved objects and v0 mangling.
Neither the probe nor the node is executed.

```sh
p=research/work-items/RE-001-node115-validator-state-27edd50
bash "$p/check.sh" >work/validator-state.log
cmp work/validator-state.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x27edd50 --stop-address=0x27edfef artifacts/node/115/hl-node
```
