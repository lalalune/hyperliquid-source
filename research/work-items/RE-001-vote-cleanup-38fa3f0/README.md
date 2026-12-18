# RE-001 #3906 | VoteGlobalAction cleanup and the shared map arm

Foundation allocation, rust-core dependency. Linux x86-64 node #115 only,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f6d105cc83. The [ownership inventory](../RE-001-node115-foundation-owner-evidence/functions.tsv)
left 0x38fa3f0 open. This packet attributes the cleanup through the
[alternate vote ordering model](../RE-001-node115-alt-vote-ordering).
It does not assign first-party credit or change any gate.

## Evidence

ELF virtual addresses. [census.json](census.json) stores the entire target
FDE body [0x38fa3f0,0x38fa6f4), caller slices, raw switch words, all case
offsets, object relocation sites, resolved destinations, FDE details and LSDA.

* 0x38f1a00 skips the call at 0x38f1a13 for dword 134.
  0x38f58d0 multiplies the index by 240 at 0x38f5905 and passes the row
  at base + 704 + index * 240 to the call at 0x38f591e. A third direct call
  is at 0x39333be in 0x3933320 with the same preceding 25 bytes.
* The entry subtracts 20 from the qword at +0 and substitutes 77 on
  unsigned borrow. Above index 109 it returns via +735. The remaining
  dispatch uses signed offsets from 0x79e920. All 110 words agree with
  the compiler's table after subtracting the respective function addresses.
  Entries 8, 12 and 14 route to +108 and tail-call 0x38eff00 with +8.
  This shares one map destructor. Entry 94 compares the nested qword with
  0x8000000000000014 and skips the action destructor on equality.
  Entry 80 distinguishes both the high-bit sentinel and zero at +0x30.
  Entry 89 also reaches 0x38f2330 on the unwind edge of 0x38f2ba0.
* The model explains these as shared byte-map cleanup, optional validator
  vote, optional decimal and reference oracle fields. The index numbers
  describe this destructor's table, not wire discriminants. Neither the
  exact source names nor a change from u8 to bool in the wire type follows.

## Implementation and comparison

[build.sh](build.sh) makes a temporary copy of the MIT model. The shared
layout uses bool as the representative of the byte in J_ to group it with
N_ and P_. This models destructor selection only. Keeping u8 in the same
build emits 788 bytes and separates entry 8 (+335) from 12 and 14 (+143).
The comparison retains this negative build's hash and offsets in
[offline.log](offline.log). Extra users keep the validator destructor and
the optional decimal cleanup available to ThinLTO. The exact flags and
context are reproduction choices. These compile-only probes construct no
actions and the linker is a no-op.

Two independent builds produce the same complete 772-byte STT_FUNC,
661 bytes equal raw and 648/648 equal outside 31 four-byte object
relocations. One relocation-qualified window, zero raw-equal bodies.
Checks bind the ordered source symbols, -4 addends, complete switch,
free and panic slots, direct call and jump destinations and unwind import.
FDE instructions agree after excluding the CIE delta, PC and LSDA pointer.
LSDA bytes agree. Shifting by one byte, shortening, extending and flipping
one bit at each byte including displacements all fail the comparison.

Of 21 distinct local functions reached directly, 14 agree outside their
own displacement fields, six have different extents and 0x3930d60 has
14 unequal bytes outside its fields. See the helper hashes and offsets in
the record. No helper is registered here. The transitive targets and data
of those functions, personality implementation, allocator and linked ELF
remain open. No vtable operand is present in this window. All 21 already have separate windows on main, including node115-rsc-3930d60.
Next compare this BTreeSet instance with the existing RSC build to check
whether its 14 differences come from instruction order.

## Reproduce

From the repository root on Linux x86-64 with fresh output names.
Static only, no network, Cargo graph or captured execution.

```bash
p=research/work-items/RE-001-vote-cleanup-38fa3f0
bash "$p/build.sh" i22v1
bash "$p/build.sh" i22v2
bash "$p/build.sh" i22v3 separate
python3 -B "$p/census.py" work/i22v1 work/i22v2 --control work/i22v3
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For initial generation add `--write` to the Python command, then run
`python3 -B "$p/register.py"` and `make catalogue`. Only the new entry is
placed in dep-rust-core-02 by the register_census_delta wrapper.
