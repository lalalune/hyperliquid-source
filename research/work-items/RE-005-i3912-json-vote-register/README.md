# RE-005 #3912 · Four JSON vote and validator struct variants

Action-wire, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 2a6a845603. Replaying the original b27218609a experiment here
changed twelve anonymous LLVM reference names in the unmatched profile
helper. All four reader bodies and both raw comparison logs reproduced. Static analysis only. Does defaulting the
registration flag and retaining IO error drops explain these StrRead
reader extents? See the previous near misses in
[the instance survey](../RE-002-node115-vendored-p16-alt-instances/).
Only Register belongs to CValidatorAction among the five below.

## Evidence

All addresses are ELF VAs. Each row uses the complete .text FDE.
The caller of Register is 0x44b41f0. The other four come from 0x4730610.
The E8 operand, expectation slice and complete literal agree independently.
The checker reads both the real call and the reader's reference to the
slice for each match. For the miss it checks the call and the slice contents.
See offline.log for exclusive ends, FDE/LSDA addresses, hashes, raw call
bytes, control lengths and per-operand results.

| Variant | Entry | E8 | Expectation slice | Raw / size | Equal outside fields |
|---|---|---|---|---|---|
| EnableQuoteToken | 0x3f98550 | 0x473153d | 0x647d9a8 | 2030/2266 | 2022/2022 |
| Register | 0x3f9da00 | 0x44b432f | 0x647d838 | 3773/4130 | 3754/3754 |
| ModifyNonCirculatingSupply | 0x3fa3970 | 0x4730e02 | 0x647d9e8 | 3453/3805 | 3433/3433 |
| SetAqav2InterestEnabled | 0x3fb33e0 | 0x4730aa6 | 0x647d8c8 | 2030/2266 | 2022/2022 |
| ModifyReferrer | 0x3f9f670 | 0x4730de4 | 0x647da18 | 3587 vs 3585 | excluded |

In Register's map path 0x3f9dae2 initializes [rsp+7] to 2.
0x3f9db80 compares the eight-byte key against unjailed at 0x459698.
0x3f9db8d checks for the marker before accepting the field again.
The bool reader at 0x3fd2570 is called at 0x3f9dd32. The success path
writes the byte at 0x3f9dd4d. At 0x3f9e131 the byte is read, masked
with one and stored at 0x3f9e1a9. Thus a missing field contributes
false. This agrees with the [deployment survey](../RE-002-node115-deps-wave-deployments/).
The sequence form calls the same bool helper at 0x3f9dfa4. No claim
about a successful sequence with later required fields missing.

## Implementation and comparison

The independent model is src/node115-alt-trading-action-deserialize.
build.sh adds serde(default) only to Register.unjailed in a scratch
copy. Requiring it gives 4248 bytes. The other four object hashes
stay unchanged in that control. Dropping the IO error users from the
harness changes all five lengths. This tests code generation sensitivity.
The IO retention probe comes from RE-008-alt-state-type-decoders.
The dependency build uses the in-tree serde_json 1.0.152 and remaps
its source path to the one in #115 panic locations. These choices
do not establish the original dependency graph or source annotations.

Across the five candidates there are zero raw matches, four
relocation-qualified and one extent mismatch. The four distinct
objects have 11286/12467 equal raw bytes and 11231/11231 fixed.
They are action-wire instances of vendored serde_json, with the
vendored-crates dependency tag. No first-party byte claim. The two
2266-byte bodies have different object hashes, calls from distinct
sites and different expectation strings. No additional twins inferred.

Only 309 four-byte object fields are excluded. The checker decodes
both instruction streams and requires a displacement or immediate
at each position. The fields comprise 137 PLT32 calls, 73 GOTPCREL
references and 99 PC32 references. All addends are -4 except the
two -1 references at Register +509 and +651 to the last bytes of
profile and initial_wei. The RE-010 measure line checks 49 literal
operands. The additional checks follow 22 source locations, 13 Expected
vtables and 15 Display formatter references, as well as the call and
GOT operands. Removing a relocation, flipping the first fixed byte
and substituting another expectation fail the respective checks.
The frame reader agrees on CIE, CFI with zero padding surplus, and
the LSDA bytes over the object length in all four. Personality addresses
and placement remain open.

24 of 28 helper destinations agree outside their own object fields.
The other four differ in extent (object/target). They are peek_error
0x3ef1a90 (207/102), StrRead::parse_str 0x5c56b60 (1069/619),
VoteGlobalAction drop 0x3f3ee20 (779/788) and the profile reader
0x4120320 (5731/5809). Repeated local definitions must agree on bytes
and fields. Nested relocations are only checked where the RE-010
reader recognizes literal data. The remaining GOT checks bind slots
and imports, without rebuilding the allocator, panic or unwind routines.
No transitive identity or full gate claim.

Separate builds cover the four differing extents. The checker rereads
the linked error and parse bodies from RE-002-node115-json-reader-error-copies-link
and RE-002-node115-serde-json-reserve-link. Both agree after those
packets' placement. RE-010-alt-trading-state-json-decoders has 5306
raw and 5277 fixed bytes equal for 0x4120320. Its two 0x2710 constants
and the low-bit test on the 2 marker agree with the commission and
delegation defaults in [the state reader](../RE-008-staking-json-validator-profiles/).
The follow-up in profile.py reproduces the same 5809 bytes and
all 133 relocation positions, kinds and addends in the action harness.
Adding the bool and commission defaults to CValidatorProfile while
keeping UnvalidatedString for name and description gives 5805 bytes.
Using String for both gives the matching object. Its four string calls
reach 0x3fd60a0. In both builds the exact profile symbol is the target
of Register fields +908 and +1193, and all five outer object hashes
stay unchanged. This separates the nested comparison from the primary
5731-byte miss. It does not uniquely identify Rust field types.
See profile.log. No new profile window.

The [vote drop build](../RE-005-i3912-vote-drop-options/) gives 672/788
raw, 660/660 fixed at 0x3f3ee20 and all 110 table labels. At field +251
the original 0x36ddf40 reaches 0x36df470 (1077 bytes). This copy
reaches 0x3f40e10 (789 bytes). The OutcomeDeployOperation destructor
edge thus remains open even though the caller matches. No helper
credit or assumption of identical call graphs.

At ModifyReferrer +3545 the rebuild materializes 2^63 and decrements it
before testing the stack word. The target doubles the word and tests the
result. Both zero tests select 0 and 2^63 under 64-bit wrapping.
The checker preserves both tails and seven boundary cases. No truncation
or extra mask. Next compare the two OutcomeDeployOperation cleanup paths.

## Reproduce

Use Linux x86-64, Python 3.12.3 with assertions, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 (59807616e). From the repository root
use fresh output directories. deps.sh copies the RE-010 harness and
lockfile, selects the local vendor tree and builds offline. Both clean
model/harness builds share this dependency output. build.sh uses
16 codegen units, opt-level 3, overflow checks and ThinLTO. The binaries
are never run. comparison.json and bodies.bin retain the object data.
Add --write to the first build comparison to regenerate them.

```sh
p=research/work-items/RE-005-i3912-json-vote-register
bash "$p/deps.sh" work/base85
for d in work/set85a work/set85b; do
  mkdir "$d"
  for mode in candidate required plain wrapped profile; do
    bash "$p/build.sh" "$d/$mode" work/base85 "$mode"
  done
  python3 -B "$p/check.py" --build "$d" >"$d.check"
  cmp "$d.check" "$p/offline.log"
  python3 -B "$p/profile.py" "$d/wrapped" "$d/profile" >"$d.profile"
  cmp "$d.profile" "$p/profile.log"
done
python3 -B "$p/check.py" >work/offline85.check
cmp work/offline85.check "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py" --register
python3 -B tools/byte_window_overlaps.py
make catalogue
make verify catalogue-check
```
