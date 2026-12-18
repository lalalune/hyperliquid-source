# RE-005 #3912 · Where does the AssetWire newtype survive buffering?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Action-wire investigation. All four windows belong to foundation /
vendored-crates, serde 1.0.229. Source base 1d7bf13cce with the
[compact FinalizeEvmContract build](../RE-005-compact-finalize-50d61a0/).
No additional first-party bytes or gate change.

## Evidence

All addresses are ELF VAs. The [census](census.json) records four
complete, disjoint FDEs, the eight selected calls, relocation destinations,
CIE, CFI and exception data. The [two object bodies](bodies.bin)
occupy 615 bytes. Each has one reuse, with every destination equal
to the primary instance. The [log](offline.log) shows both clean builds.

| Target, end exclusive | Direct calls | Raw equal | Equal outside fields |
|---|---|---:|---:|
| 0x4ff0e80..0x4ff0fa6 | 0x5179766 Order, 0x51a3f63 Cancel | 260/294 | 258/258 |
| 0x4fef040..0x4fef181 | 0x5178ad4 Order, 0x51a474b Cancel | 287/321 | 285/285 |
| 0x50ae5f0..0x50ae716 | 0x53b0ede and 0x53c076e VoteGlobalAction I | 260/294 | 258/258 |
| 0x50ada00..0x50adb41 | 0x53b881e and 0x53bb98e VoteGlobalAction I | 287/321 | 285/285 |

The [earlier Order work](../RE-005-i3912-order-asset-wire/) identified
AssetWire in lower copies. Here the two compiled Order functions match
all fixed bytes of 0x5179660 and 0x51789b0. The field at +263 or +293
references the exact compiled helper symbol. The preceding literals are
OrderWireSerde and a. Cancel also supplies a. In the other pair the
caller literals select VoteGlobalAction, I, a and i in order. This
attributes the vote calls by target data and the common helper graph.
The vote parents themselves remain outside this comparison.

The short form reads a u32 through RCX and returns zero in EAX. The
long form reads it through R8 and writes 0x8000000000000004 through
the result pointer before returning that pointer. Both build Content
tag 3, allocate 64 bytes, wrap that value with tag 0x13 and retain
the exact nine bytes AssetWire at 0x91bfe2. At capacity, both call
the growth routine through 0x64e5f98. The vector element stride is
80 bytes, a key slice and 64-byte Content. The length increases after
the five 16-byte stores. These observations support serde newtype
buffering. The wrapper name is internal to this step and need not
appear in the final wire data.

## Implementation and comparison

The verifier follows the compiled Order edges before considering the
two reuses. The [control](control.sh) changes the OrderWireSerde field
and its constructor to bare u32 in a disposable tree. Neither the
994-byte nor 1,197-byte Order caller is present in the control. The
replay rejects a changed literal case, both length boundaries and a
one-bit change at each byte, including all displacement bytes.

All four functions qualify only outside relocations. The disjoint target
total is 1,230 bytes with 1,094 equal raw and 1,086 equal outside 36
four-byte fields. Each function has one PC32 literal, five GOTPCREL
slots and three PLT32 calls. Addends are -4 throughout. The two drop
edges match 0x50f0be0 outside its own fields. The resume edge goes
through 0x63f0a50 and JUMP_SLOT 0x64ee178 to _Unwind_Resume. RELATIVE
pointers resolve to allocation at 0x6355830, growth at 0x43bc0c0,
allocation error at 0x141e251 and panic in cleanup at 0x1680cab.
The two error functions match the objects outside their own fields.
The linked growth symbol agrees on 92 fixed bytes including the 80-byte
element size. Its two nested call displacements remain unplaced.

Both object frames reproduce the corresponding CIE, CFI and 40-byte
LSDA in each copy. The first two protected calls are growth and allocation
error. Their cleanup offsets are 250 and 269 in the short form and
275 and 294 in the long form. The two drop regions have action 1 and
lead to panic in cleanup. The final range includes resume with no
landing pad. No vtable dispatch was identified.

## Reproduce

From the repository root, Python 3.12.3, pyelftools 0.33, GNU nm,
rustc 1.95.0 (59807616e), LLVM 22.1.2, ThinLTO with checked overflow,
13 dependency and three final units. Use the two existing clean builds
from the compact packet or create them once as follows. No captured
binary or linked driver is executed.

```sh
p=research/work-items/RE-005-asset-wire-content-4ff0e80
h=research/work-items/RE-005-compact-finalize-50d61a0
bash "$h/build.sh" fin28a
bash "$h/build.sh" fin28b
bash "$p/control.sh"
python3 -B "$p/census.py" work/fin28a work/fin28b work/fin28bare > work/fin28bare/replay
diff -u "$p/offline.log" work/fin28bare/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Remaining gaps

The allocator body, nested helper calls, personality linkage and
whole-ELF layout are outside the claim. Next isolate the VoteGlobalAction I
caller build and check the adjacent i field with the same error ABI.
