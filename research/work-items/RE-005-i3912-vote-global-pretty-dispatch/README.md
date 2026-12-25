# RE-005 #3912 · VoteGlobalAction pretty JSON dispatch at 0x46bd4e0

Component action-wire. Sole target Linux x86-64 node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source reference 5d6c798b78. compare.py and frames.py are shared with an
earlier unregistered VoteGlobal MessagePack comparison. Can the pretty dispatcher be compiled with the same
argument projections, tail calls and failure paths across all 114 slots?
One complete relocation-qualified FDE. No gate request.

## Observations

ELF VAs. At 0x36b0549 the Action dispatcher starting at 0x36aef70
calls 0x46bd4e0 after setting up Action, VoteGlobal, type and
VoteGlobalAction. The HH packet's caller check re-reads this block.
FDE 0x12bbb58 covers [0x46bd4e0, 0x46bf395). The entry reads a word,
subtracts 20 and selects the difference on no borrow, otherwise 77.
The jump at +40 uses signed 32-bit entries relative to 0x7d73ac.
The 114-entry bound comes from the compiled table relocations and
distinct instruction starts in this FDE. This is an internal enum layout.
There is no general input validation claim for out-of-domain words.

* W at 0x46be567 loads a word at +8. The jump at 0x46be578 goes to
  0x472d090. The jj block at 0x46bdeea reads a dword at +8 and jumps
  at 0x46bdef9 to 0x4726ea0. Each restores the stack before transfer.
  The dword load alone does not determine the logical integer width.
* L calls the constructor 0x471d200 and passes a pointer at +56 to
  0x467afe0 at 0x46bdc5c. Success passes pointers at +8 and +32
  to the same writer 0x4678b60 at 0x46bdc7a and 0x46bdc9b. The
  first writer also serves nn and lll and calls 0x469a670.
* dd passes the address at +24 at 0x46beab5 and two words at +8
  and +16 at 0x46beacc. bbb and ccc reach the same 0x467e4a0
  from 0x46beef7 and 0x46be278. N uses 0x4679970 twice.
* census.json retains full original and linked text, FDE, CIE,
  LSDA and table bytes. slots and linked_slots give offsets from
  the corresponding entry for each block, success-path call or
  tail jump and literal relocation. Each of the 139 literal references
  is checked against object data and both ELF files. For the 24 tags
  without a caller key, embedded records the RIP-relative key load,
  length setup and next call inside each first callee. Other branches
  are covered by the complete text comparison, without execution.

## Implementation and controls

driver.rs uses the independent typed RE-010 models and local serde
derives. The two outer enums and retained method addresses provide
compilation context only. Outlined keeps inner results opaque to LLVM.
Borrowed retains the wrapped serializer to preserve pointer passing.
TokenField retains its own serialization entry. Without this last
retention an earlier probe matched the dispatcher but differed in
0x467afe0 at +22 through +28. The final build reproduces that helper.
The infer control lets LLVM infer results, turning W and jj into calls
and giving 7,857 bytes. The promote control drops the inner method
references and gives 7,876 bytes. These are compilation experiments.
The actual source attributes and original optimization settings remain
unknown. Labels and collection element types remain layout hypotheses.

The build uses the locked RE-010 harness, a temporary copy of the
vendored serde_json 1.0.154 with the pretty-force-epoch profile,
direct writer forwarding and an opaque collection end result.
The scoped bootstrap setting supports the harness's symbol mangling.
Only independent Rust is compiled. No captured binary or driver runs.

## Reproduce

From the repository root on Linux x86-64 with the locked sources,
rustc and cargo 1.95.0, Python, Capstone, pyelftools and GNU nm.
Use two fresh output directories. The log records versions and hashes.

```sh
p=research/work-items/RE-005-i3912-vote-global-pretty-dispatch
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/pretty-dispatch-a
bash "$p/build.sh" work/pretty-dispatch-b
python3 -B "$p/census.py" --builds work/pretty-dispatch-a work/pretty-dispatch-b
python3 -B "$p/census.py"
python3 tools/byte_window_overlaps.py
```

For regeneration only, append --save to the two-build comparison,
run `python3 -B "$p/register.py"`, then `make catalogue`. The registration
uses register_census_delta and the fp-action-wire shard.

## Results and limits

The two builds agree on the object and report. Of 7,861 bytes, 6,647
match raw in ET_REL and 6,612 in the link. All 6,537 outside 331
four-byte RELA fields agree. These fields comprise 140 PC32 (table
and literal loads), 190 PLT32 (164 calls and 26 tail jumps) and one
GOTPCREL (panic in cleanup). Each has addend -4. All table slots
agree with separate PC32 addends. Direct destinations preserve sharing,
including the landing pad drops at 0x46eb800 and 0x46eb8b0.
The _Unwind_Resume PLT shape is checked. No vtable call was seen here.

CIE and FDE bytes agree excluding the personality displacement, CIE
distance, initial PC and LSDA displacement. All 443 CFI operations
align. The 529 LSDA bytes agree. Its 89 intervals cover all 165 calls,
with 35 distinct nonzero pads. The verifier rejects altered fixed bytes,
missing relocations, table damage, changed bindings and unwind corruption.

Of 79 direct helper destinations excluding the PLT, 14 also match
outside relocations in this build (3,724 bytes). Their frame encodings
agree under the same placement exclusions, with two plain CIEs and
12 LSDAs. These already registered bodies receive no additional credit.
Nested bindings are recorded but their identities are open, as are
the 65 other helper extents, personality implementation, indirect
runtime linkage, full serializer semantics and whole-ELF identity.
Next resolve why L's 0x4678b60 is 414 bytes versus 234 here.
