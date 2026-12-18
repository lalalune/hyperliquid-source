# RE-008 #3928 Proposal tree construction at 0x1ce0aa0

Staking call path, foundation allocation, rust-alloc dependency.
Linux x86-64 node #115, ELF virtual addresses, artifacts/node/115/hl-node
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference source 6c7e8e3fb0. Does the 160-byte row that explains the
[CStaking destructor](../RE-008-staking-cstaking-drop/) also reproduce
the tree constructor reached from the proposal map reader?

## Evidence

| Caller FDE, end exclusive | Direct call | Destination |
|---|---|---|
| 0x27cb1b0..0x27cb661 | 0x27cb4e9 | 0x2da7120 L1Map row conversion |
| 0x2da7120..0x2da730a | 0x2da720f | 0x23b62a0 BTreeMap from_iter |
| 0x23b62a0..0x23b6471 | 0x23b6379 | 0x1ce0aa0 bulk_push |

The first FDE loads 0xa0 at 0x27cb254, references L1TxHash at 0x459370
from 0x27cb28b and calls the previously compared Proposal reader
0x1ad6690 at 0x27cb2c8. The last destination spans
[0x1ce0aa0,0x1ce170e), followed by INT3. FDE 0x10a9fcc, 63 CFI bytes,
104 LSDA bytes at 0x1c3898 and CIE 0x103d604 after personality placement
agree. The caller chain and layout support this allocation. Type spelling,
hash decoding and the original build profile remain inferences.

## Reproduce

From repository root with rustc 1.95.0 (59807616e), Capstone 5.0.7
and pyelftools 0.33. Choose fresh direct children of work so the
relative paths in the copied Cargo workspace still resolve.

~~~sh
p=research/work-items/RE-008-staking-proposal-bulk
build=research/work-items/RE-008-staking-cstaking-drop/build.sh
bash "$build" s23-a
bash "$build" s23-b
bash "$build" s23-user user
python3 -B "$p/verify.py" work/s23-{a,b,user}/objects >work/bulk.log
cmp "$p/offline.log" work/bulk.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

The existing [state harness](../RE-008-alt-state-type-decoders/harness/state/)
uses the locked offline full-feature release build with ThinLTO, limit 45,
v0 names, saved objects and final link suppressed. The script retains
CValidator set iteration and uses Hash32 for the proposal keys. It
instantiates the sysroot B-tree builder with DedupSortedIter over
Vec::IntoIter of (Hash32, Proposal). No captured or candidate code runs.
For regeneration add --write to the comparison, refresh offline.log,
run `python3 -B "$p/register.py"` and `make catalogue`.

## Implementation and comparison

Both builds agree on the cgu.01 function, relocation map, helper
comparisons and exception metadata. Of 3,182 bytes, 3,041 agree raw and
3,038/3,038 agree outside the compiler fields. Both same-length FDEs
match after masking. Only 0x1ce0aa0 is placed and registered. The other
hit 0x4cc5e00 receives no credit here. This adds one dependency comparison
and zero first-party bytes.

The 7 PC32, 8 PLT32 and 21 GOTPCREL fields are disjoint four-byte
operands with addend -4. The verifier checks the decoded instruction
sites and writes destination minus four minus operand VA to each field
of a compiler copy. All 3,182 bytes then agree. The destinations are
observed link assignments. census.json retains the raw target, symbol
bindings, three assertion strings and four source Locations with path
checks, GOT slots and dynamic symbol indices. bodies.bin is the original
unlinked body. The register calls through rbx follow the allocator
load at 0x1ce0bb4. The r14 and rcx calls follow the memcpy load at
0x1ce124f and copy at 0x1ce1259. No vtable reference was identified.

The 20-byte User key control emits 3,163 bytes. One-byte shifts,
truncation and dropping any one mask fail. Flipping one low bit per
byte breaks placed equality everywhere. A memcpy to memmove slot
substitution survives masking and fails placement.

## Results and limitations

Four direct helpers agree outside their own fields in these builds,
including the proposal drop at 0x1c5d8f0 and iterator step at 0x266e760.
The nested vote map drop at 0x246e590 is 699 compiled bytes against
849 target bytes. Its separate catalogue row node115-rsc-246e590
does not establish this build's helper closure. Recursive relocation
placement, the unwind PLT implementation, runtime bindings, full
component denominator and ELF identity remain open. No gate change.
Next compare the vote map cleanup against the 849-byte specialization.
