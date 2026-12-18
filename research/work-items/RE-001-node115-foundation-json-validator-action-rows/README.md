# RE-001 #3906 · Validator action sequence

Foundation, Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference cd48e6e269. Which vote key explains the sequence arm, and
how does it clean up a partially populated vector?

## Evidence

ELF VAs. The complete FDE spans [0x37716b0, 0x37719db). At 0x402dd66
the parent references ValidatorL1VoteTracker. Both calls to 0x3c787b0
lead to a dispatcher with sequence call at 0x3c788a1 and object call
at 0x3c789e2. The pair seed at 0x3f64390 calls key reader 0x4730180
and value reader 0x4050b60. The object arm also calls 0x4730180 and
reaches 0x4050b60 via 0x3f49d00. The latter value reader references
the four-field ActionTracker description at 0x40518f6. Both arms use
collector 0x3cb9810 and cleanup helper 0x3da4490. The 304-byte stride
at 0x3771720 agrees with growth at 0x43bd11c.

The key reader calls 0x3fb9c00, whose lea at 0x3fb9ce6 selects table
0x6492b88. Both builds contain a seven-slot table with R_X86_64_64
references. Every one-byte string agrees in order with the corresponding
target RELATIVE referent, D Q C P G O E. Swapping the first two slots
would preserve the lengths but change the referenced bytes. At
0x3da4508 cleanup compares against 5 and branches to the path calling
0x3d94000. This is consistent with the model's O variant at index 5.

## Implementation and comparison

The MIT probe adapts ordered declarations from
RE-001-node115-foundation-json-global-vote-rows and the ActionTracker
layout from RE-008-alt-state-type-decoders. Retaining the validator
reader alone produced 880 bytes and an inline row loop. Retaining key
or value destructors did not fix that mismatch. Also instantiating the
global vote reader gives a call to Vec::drop and reproduces this body.
The extra instantiation shares outcome types and only supplies codegen
context. The original crate partition and inner field types remain unknown.

Two clean builds agree on 757/811 bytes raw and 751/751 outside 15
four-byte fields. Growth, Vec::drop (215/247 raw), collector, error
constructor and pair and vector destructors also qualify separately.
The pair seed measures 1,226 versus 1,267 bytes. Replay checks error,
end, growth and duplicate branches and rejects alternative seed, collector
and cleanup destinations. Next isolate the seed's JSON error path
and compare it with the common value reader.

## Reproduce

One relocation-qualified visitor, zero raw-equal functions. No helper or
sibling window credit. census.json records raw and compiled hashes, every
PC32, PLT32 or GOTPCREL field with addend -4, destinations, helper
measurements and exception data. The LSDA bytes agree. The CIE and FDE
comparisons treat the personality, CIE reference, initial PC and LSDA
pointer separately. Replay checks the duplicate key literal, a one-byte
shift, an opcode flip, each displacement mutation and valid but incorrect
destinations. No recursive helper, data, vtable or whole ELF closure.
No gate change.

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12 with assertions,
Capstone 5, pyelftools and GNU c++filt. Use fresh build directories from
the repository root. Cargo.lock and build.sh select offline release
ThinLTO, 16 codegen units, overflow checks and v0 symbols. Static only.
Neither the captured program nor the probe binary runs.

```sh
p=research/work-items/RE-001-node115-foundation-json-validator-action-rows
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/vab26-$i"; done
python3 -B "$p/replay.py" work/vab26-1 work/vab26-2 >work/vab26-replay.log
cmp "$p/offline.log" work/vab26-replay.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used replay.py with --write. Registration uses census.py
with --register followed by make catalogue.
