# RE-007 #3916 · MarginTableSerde result cleanup at 0x3008c40

Risk allocation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 34abd96e43 and the adjacent RE-007-risk-clearinghouse-seq-read
build and CFI helpers. Which result does the MessagePack reader destroy
on its three depth-counter unwind paths?

## Observed edges

One .text FDE covers ELF VA [0x3008c40,0x3008cbd), file offsets
[0x3007c40,0x3007cbd). The parent [0x3349dc0,0x334b85d) references
`struct MarginTableSerde with 3 elements` via 0x64646e0 at 0x334a737
and 0x334b117. Its LSDA at 0x2ac914 contains these cleanup rows.
The Location records select rmp-serde/src/decode.rs, column 17.
The source lines in the local 1.3.0 copy each invoke depth_count!.

| Path inferred from line | Protected range (end exclusive) | Landing pad | Stack slot | Call |
|---|---|---|---|---|
| Extension, 621 | 0x334b680..0x334b68d | 0x334b729 | +128 | 0x334b734 |
| Map, 588 | 0x334b68f..0x334b69c | 0x334b714 | +128 | 0x334b71f |
| Array, 569 | 0x334b69e..0x334b6ab | 0x334b6ff | +192 | 0x334b70a |

Each protected call uses GOT 0x64df520 → 0x1681da0. All three pads
save RAX in RBX, pass the stack slot to the same destructor and jump to
0x334b855, which resumes unwinding through 0x63f0a50. An action-1 row
covers [0x334b702,0x334b739) with landing pad 0x334b767 and indirect
destination 0x1680cab. The verifier checks this subset of the call-site
table. It leaves the type and action chains open.

## Rust comparison and interpretation

[seed.rs](seed.rs) takes the address of core drop glue for
`Result<MarginTableSerde, rmp_serde::decode::Error>` using the
[existing wire type](../../../src/node115-risk-margin-table-serde/src/lib.rs).
Two clean builds agree on [drop.bin](drop.bin), all operand records and
nine decoded CFI rows. The target FDE has no LSDA. Of 125 bytes, 106
agree raw and 105/105 agree outside five four-byte RELAs with addend -4.
One relocation-qualified rust-core dependency, no first-party credit.

- The overflow flag after NEG selects the high-bit-only error niche.
  PC32 +25 references 0x656648. All seven table entries match the
  compiler PC32 addends after subtraction of the table field offset.
  Tags 0 and 1 select +38, 2 through 4 select +123, and 5 and 6
  select +101. Above 6 the unsigned branch goes directly to +123.
- PLT32 +44 tail-calls the I/O error drop at 0x3025e80 on the address
  at +16. The earlier RE-002-node115-wave20-alloc-drop-link bytes match
  all 209 bytes of this destination. This build's local callee is 173
  bytes. That gap remains. The other reader at 0x1881520 differs at
  offsets 39 and 40, loading the value there instead of its address.
- The three GOTPCREL fields +64, +97 and +119 select 0x64df4a0 →
  0x635de30. The compiler calls _rjem_sdallocx through the crate's
  allocator shim. Success checks capacities at +0 and +24, with byte
  sizes equal to the first capacity and 24 times the second. This fits
  the description String and Vec of 24-byte tiers. Tags 5 and 6
  release a String with capacity at +16. Zero capacities skip release.

These observations support the result layout. They do not identify
every scalar or prove that overflow is reachable. The parent, alternate
reader, allocator and I/O drop get no new registration.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, Capstone
5.0.7, pyelftools 0.33, GNU binutils 2.42 and rustc 1.95.0:

```sh
p=research/work-items/RE-007-risk-margin-result-drop
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
make verify catalogue-check
```

Initial export adds --write and captures stdout in [offline.log](offline.log).
After initial registration regenerate with make catalogue. The verifier
uses the existing locked margin-table crate in two temporary directories
under work/, replacing the binary root and preserving the allocator shim.
Cargo is offline with two jobs, opt-level 3, overflow checks, 16 CGUs,
ThinLTO, saved objects, v0 names and a no-op linker. No captured code runs.
[records.json](records.json) preserves the object fields and comparison.
Mutations cover all five destinations, seven dispatch entries, five code
bytes, truncation, a missing record, two addends and one parent landing pad.
Raw unwind encoding, helper linkage and whole-program identity remain
open. No gate change. Next compare I/O drop inlining against the earlier
209-byte build.
