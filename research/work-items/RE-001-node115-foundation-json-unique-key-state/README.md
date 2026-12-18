# RE-001 #3906 · Unit-keyed vote state sequence

Foundation, Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference cd48e6e269. What accounts for the sequence arm of the
272-byte vote state map, and can the outer loop identify nested voters?

## Evidence

ELF VAs. The complete FDE spans [0x376f630, 0x376f89d). The reader
at 0x3f82010 references the three-element RawSignatureTracker string.
Its calls at 0x3f823b0 and 0x3f8267f reach 0x3c76c30. This dispatcher
calls the sequence arm at 0x3c76d21 and the already registered object
arm at 0x3c76e62. Both are 621 bytes. They differ in code and bindings.
The sequence seed 0x3f76870 calls 0x3fd2750 then 0x405be20. The object
seed 0x3f48d40 also calls 0x405be20. That reader references the two-field
UniqueKeyState description at 0x405c6c6 and reaches the previously
compared vote map 0x3739a70 through 0x3c7b1d0. Both outer arms call
0x3d8ac70 for cleanup and 0x3cc5650 for collection. The multiplier at
0x376f690 agrees with the 272-byte growth stride at 0x43bbd6c.

## Implementation and comparison

The MIT probe uses unit keys and the RE-008-alt-oracle-hip3-template
UniqueKeyState. It reuses the ordered vote declarations, 32-byte
BridgeValidator, CValidator and unit payload model of
RE-001-node115-foundation-json-global-vote-rows. The key and inner
type names are inferred. An alternative with two User keys and Signature
payload produced the same visitor text, but the panic destructor for
0x36d6e90 was 916 bytes against 184 and its visitor FDE had four extra
trailing zero bytes. The nested model brings this destructor to 184
bytes with 154 raw and full agreement outside relocations. The final
two builds pass the strict CIE, FDE and LSDA check.

The visitor agrees on 558/621 bytes raw and 553/553 outside 17 four-byte
fields. Growth, both row cleanup sites, error constructor and vector
destructor qualify as separate helper checks. The sequence
seed measures 966 versus 1,007 bytes. Replay checks tags 0x88 and 0x87,
capacity and duplicate branches and rejects substituting the vault seed,
collector or exchanging cleanup destinations. The outer function alone
cannot distinguish the nested types. Next compare the seed's unit parser
and its handling of the second element.

## Shared collector

After exhausting the assigned range, follow the direct call at
0x376f7c0 to the open foundation helper [0x3cc5650, 0x3cc57b4).
The replay uses the exact relocation symbol of that call to select the
compiled definition. Two crate instances have the same demangled name.
Only the referenced definition is compared here and the target is
counted once. Four other direct calls at 0x3727a37, 0x37493d0,
0x378ac61 and 0x37b0e7d are checked as well.

The two-row test at +0x21 splits the path. Zero rows reach VecDeque
shrink at +0x87. A singleton advances by 272 bytes at +0x33 and calls
BTreeMap construction at +0x58. Two through twenty rows set the failure
discriminant and discard the rows. From 21, the call through 0x64e8150
resolves to 0x36fa9f0 and rejoins that same failure path at +0xcd.
This matches the template's zero ring capacity for a 272-byte row and
the fact that any two unit keys compare equal. Replay checks these
branches and rejects exchanging the empty and singleton calls or the
vector and deque cleanup calls.

The collector agrees on 312/356 bytes raw and 308/308 outside 12 fields.
Its BTreeMap constructor, shrink, Vec::drop and both unwind destructors
qualify as secondary checks. The sort helper measures 238 versus 258
bytes. The collector FDE is 60 bytes in the object and 56 in the target.
Replay checks both lengths, requires precisely four trailing DW_CFA_nop
zeros in the object and checks all common CFI bytes. Both records are
retained in offline.log. The visitor FDE is 84 bytes in each.

## Reproduce

Two relocation-qualified windows, zero raw-equal functions.
870/977 raw bytes and 861/861 outside 29 fields. Only the visitor and
its collector are counted. census.json records raw and compiled hashes, every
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
p=research/work-items/RE-001-node115-foundation-json-unique-key-state
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/uqb26-$i"; done
python3 -B "$p/replay.py" work/uqb26-1 work/uqb26-2 >work/uqb26-replay.log
cmp "$p/offline.log" work/uqb26-replay.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used replay.py with --write. Registration uses census.py
with --register followed by make catalogue.
