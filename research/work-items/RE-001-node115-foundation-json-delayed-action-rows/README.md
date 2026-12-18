# RE-001 #3906 · JSON delayed action rows

Foundation, Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference cd48e6e269. Can the delayed-action map be distinguished from
the pending withdrawal queue even though both share growth code?

## Evidence

ELF VAs. The complete FDE spans [0x3743b70, 0x3743e8f). The reader
at 0x4030810 references the six-element ActionDelayer description at
0x40317ab. Its two calls at 0x4031059 and 0x403119c reach 0x3c978f0.
That dispatcher calls the map visitor at 0x3c97b22 and the sequence
visitor at 0x3c979e1. Both use 0x3da42d0 for cleanup and 0x3cbed70
for collection. The map key path through 0x3f48390 reaches 0x472e8c0.
Growth via 0x64e64f8 resolves to 0x43bbc60 with 40-byte stride.

The value reader at 0x3fbe210 calls 0x38aeb70. The latter references
DelayedAction at 0x38aec23 and calls 0x3fd7b40. Its 328-byte stride at
0x38aebd0 agrees with the cleanup multiplier at 0x3da436d. Both paths
call 0x3d8e910. This separates it from the 32-byte withdrawal elements
of RE-001-node115-foundation-json-withdrawal-queue.

## Implementation and comparison

The MIT probe reuses the withdrawal queue's chrono 0.4.38 NaiveDateTime
wrapper and the family_b L1Map and DelayedAction from
RE-005-i3912-l1map-rmp-visitors-2. The outer pair stride and inner
element width are established. Exact date grammar, nested action types
and accepted field aliases remain inferred.

Two clean builds agree on 730/799 raw bytes and 723/723 outside 19
four-byte fields. The key helper, custom error and vector drop also
qualify. Probe and target lengths differ for the vector reader (679/711),
growth (88/100), peek_error (207/102), cleanup (427/445), collector
(465/459) and pair drop (209/195). The serde_json/src/read.rs panic
Location is 597:9 versus 570:9. Replay checks the key error and end,
colon, overflow, value, growth and duplicate branches. It rejects the
date-only key reader, withdrawal reader and collector and a swapped
destructor. Next compare the inlining of the inner vector reader.

## Shared date-time key reader

The calls at 0x3743c24 and 0x376454d both reach the complete FDE
[0x3f48390, 0x3f48455). The second site is in the previously registered
withdrawal queue visitor. Replay follows each compiled visitor's first
PLT32 relocation to its own definition of next_key_seed for Time. The
four builds agree on the same 197-byte object body, five fields,
symbol roles and target bindings. This is one serde_json dependency
window following the attribution of RE-002-node115-vendored-p16-alt-instances.
Its functions.txt lists this address as an input. The packet's eleven
registered instances exclude this key.

At 0x3f483a0 the helper calls has_next_key at 0x3f479f0. If the key
is absent, 0x3f483c1 branches to 0x3f4841e. Otherwise a maximal read
position takes the overflow path at 0x3f483ce. The string reader at
0x3f483e6 uses slot 0x64e08f8 resolving to 0x5c56b60. A parse error
branches to 0x3f48412. The direct call at 0x3f48401 reaches 0x472e8c0,
consistent with chrono's NaiveDateTimeVisitor. Success copies twelve
bytes at 0x3f48430. This distinguishes the time key from the date
control at 0x3f47d40 without identifying the full grammar.

The CIE agrees and the 44-byte FDE agrees outside its CIE reference
and initial PC. The key has no LSDA. The panic Location at 0x6479d30
has the same path bytes and coordinates as the visitor Location at
0x647dd08, but a different address. Substitution fails even though the
text still agrees. Both differ from the probe at line 597 vs 570.

## Reproduce

Two relocation-qualified functions, zero raw-equal. The key adds
178/197 raw and 177/177 outside five fields. The combined result is
908/996 raw and 900/900 outside 24 fields. The queue visitor remains
a control. census.json records raw and compiled hashes, every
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
p=research/work-items/RE-001-node115-foundation-json-delayed-action-rows
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/dlb26-$i"; done
q=research/work-items/RE-001-node115-foundation-json-withdrawal-queue
(cd "$q" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$q/build.sh" "work/q-21-$i"; done
python3 -B "$p/replay.py" work/dlb26-1 work/dlb26-2 --queue work/q-21-1 work/q-21-2 >work/dlb26-replay.log
cmp "$p/offline.log" work/dlb26-replay.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used replay.py with --write. Registration uses census.py
with --register followed by make catalogue.
