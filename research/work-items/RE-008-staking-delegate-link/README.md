# RE-008 #3928 · TokenDelegate lookup and destructor linkage

Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 16a103c42a with the [TokenDelegate packet](../RE-008-staking-token-delegate/)
from this lane. Can the caller and both of its direct callees coexist in
one relocatable link with matching instructions and unwind programs?

## Evidence

The E8 calls at 0x2c063da and 0x23854b0 reach 0x2c68bb0. At +0x3a the
caller passes the unused native-guard error to 0x2c94f00. At +0x201 it
queries the exemption set at 0x243c970. The previous standalone probe
reproduced the caller with an external drop thunk (6 bytes) and a lookup
wrapper with three differing branch bytes. In this build both calls
resolve to definitions in group.o. The lookup's sole GOT relocation is
for memcmp at 0x64dfb50. The destructor references the I/O drop at
+309, +390 and +453 and the nested drop at +498 and +768 (field offsets).

The guard tag at 0x2c68bca is exactly one past the second table.
The destructor reads the u16, takes the greater-than-239 branch,
falls through the greater-than-351 check and subtracts 240.
For 0x10a the resulting index 26 exceeds 25. The JA at 0x2c94f4a
takes the pop/return path at 0x2c950ba with no payload access.
The adjacent 0x109 instead indexes cell 25 and reaches 0x2c94fd9.
Reading a 27th cell would use the next table's first word with
the wrong base. These controls explain why the recorded call to
drop is compatible with the mock-free harness.

All ranges are ELF virtual addresses with exclusive ends. Each row
checks a complete STT_FUNC against the FDE. See records.json for the
symbols, original operand encodings, field addends, CFI and LSDA bytes.
bodies.bin contains unplaced compiler output in row order.

| Function | Range | Raw equal | Outside fields | Fields |
|---|---|---:|---:|---:|
| TokenDelegate | 0x2c68bb0..0x2c68e80 | 693/720 | 692/692 | 7 |
| BTreeMap::get | 0x243c970..0x243ca3f | 203/207 | 203/203 | 1 |
| Error drop | 0x2c94f00..0x2c9524a | 788/842 | 778/778 | 16 |
| I/O drop | 0x2c96c90..0x2c96d61 | 189/209 | 189/189 | 5 |
| Nested drop | 0x2ca2460..0x2ca2542 | 210/226 | 210/210 | 4 |

All 2,204 bytes agree at the recorded placement. No whole function
agrees raw. For each zero four-byte PC32, PLT32 or GOTPCREL field
the verifier checks its instruction and computes S + A - P using
the recorded VA of the referent or slot. It checks the four external
Rust slots, allocator and personality RELATIVE values, memcmp import,
unwind PLT jump and 31,557,600.0 constant. The four switch tables
at 0x60b06c, +624, +728 and +872 have 225 PC32 entries. All 900
placed bytes match and every case lands on a decoded instruction.
Shifting the table four bytes fails. Single-bit changes at all 2,204
code positions, truncation and shifting any of 33 bindings by one fail.
Sixteen additional controls replay corrupted copies of group.o through
the comparator. Each direct call is independently redirected to the
other symbol. The remaining changes affect the caller endpoints,
a call addend and relocation kind, the time constant, the outer
LSDA and the first and last table addends of all four subtables.

## Implementation and controls

staking.rs adapts the previous MIT caller and uses the existing
[locked error model](../RE-001-i3925-vaults-error-drop/) with 16-byte
alignment. E266 and E51 model tags 0x10a and 0x33. Returning the
address of the monomorphized get preserves the method as a callable
definition. The guard is in the model's root module. Both are build
context choices. Names, alignment and non-dropping filler remain
inferences.

This is a **per-codegen-unit experiment**. The two rustc invocations
use identical source and differ only in the branch-folding switch.
The build requires identical post-ThinLTO bitcode for all seven local
units. GNU ld -r links each whole unit exactly once, with folding
disabled for the staking unit (2) and normal for the other six. No
section or instruction edits. Neither uniform setting reproduces
the group. Default folding shortens the caller to 718 bytes. Globally
disabling it grows the error drop to 901 bytes and changes offsets
132, 133 and 135 in get.

Linking the staking unit last gives equal CFI including padding for
all five functions. Ascending unit order with the same objects gives
the same caller bytes and four extra trailing DW_CFA_nop in its FDE.
The CIE comparison normalizes the checked personality pointer only.
The three destructor LSDA byte sequences agree. Frame addresses and
relative pointers are decoded separately from the instruction bodies.

## Reproduce

Run at repository root on Linux x86-64 with rustc and cargo 1.95.0
(59807616e, LLVM 22.1.2), GNU ld 2.42, Python 3.12, pyelftools 0.33
and Capstone 5.0.7. Use fresh output directories. The builds are
offline, with a disabled final linker and one explicit partial link.
Only the independently built test executable runs. harness.py links
the unchanged units 0, 5 and 2 into the recording tests from the
previous packet. Its allocator shims come from the test crate. It
reuses the source layouts, substitutes E51, E149, E266 and E267 and
omits the mock drop event because the real Rust drop is linked.
All 276 interpreted cases agree on result variants and external call
traces, including registration and ledger failures, equality at expiry,
zero amount and all non-self kind bytes. The four GOT contracts are
recording helpers in these tests. The captured program never runs.

```sh
p=research/work-items/RE-008-staking-delegate-link
for d in td-link-a td-link-b; do bash "$p/build.sh" "$d"; done
python3 -B "$p/verify.py" work/td-link-{a,b} >work/td-link.log
cmp "$p/offline.log" work/td-link.log
for d in work/td-link-{a,b}; do
  python3 -B "$p/harness.py" "$d" >"$d/harness.log"
  cmp "$p/harness.log" "$d/harness.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Remaining gaps

No additional window or gate credit. The shared functions and copies
already have independent coverage. This link establishes one compatible
local configuration. It cannot recover the original flags, final layout,
opaque error payloads, indirect vtables, full allocator and unwind
implementations or the four external Rust callees in this same build.
Next compare the ledger and registration request layouts across the GOT
boundary using the aligned error type.
