# RE-011 #3918 | Buffered Reth115 transaction payloads

Component evm, Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d6ee39d7b2 plus RE-011-evm-reth-buffered-44f1bd0 and
RE-011-evm-tx-collect-1768fe0. Why do all five Vec payload builds in
the buffered envelope packet fail extent comparison?

## Evidence

The envelope's jump table at ELF VA 0x7d0254 leads to these E8 sites.
Each is the only direct call scan hit for the indicated .eh_frame range.
The caller passes a payload pointer at row +16. Ends are exclusive.

| Tag | Call | Start | End | Old size | Raw equal | Outside relocations | Calls | Keys |
|---|---|---|---|---:|---:|---:|---:|---:|
| Legacy | 0x44f1d68 | 0x44ecc50 | 0x44ed0c6 | 1153 | 1058/1142 | 1054/1054 | 19 | 3 |
| Eip2930 | 0x44f1f40 | 0x44edc30 | 0x44ee006 | 993 | 904/982 | 898/898 | 17 | 4 |
| Eip1559 | 0x44f1e58 | 0x44ed5b0 | 0x44ed9a6 | 962 | 937/1014 | 926/926 | 18 | 4 |
| Eip4844 | 0x44f1ecc | 0x44ee010 | 0x44ee443 | 1017 | 991/1075 | 979/979 | 20 | 4 |
| Eip7702 | 0x44f1de0 | 0x44ee730 | 0x44eeb45 | 986 | 963/1045 | 953/953 | 19 | 4 |

Legacy loads 16 bytes at payload +0x30 with movaps at 0x44ecdf4,
stores via movups to rsp+0x18 and passes that address to 0x43c44c0
at 0x44ece09. EIP-2930 uses +0x40 and rsp+0x20 at 0x44edd9d.
The last three variants each make two copies to rsp+0x20 from +0x40
and +0x50. Their first loads are at 0x44ed765, 0x44ee1c8 and
0x44ee8e5. Their named paths send maxFeePerGas and maxPriorityFeePerGas
through 0x41c6610 first. The extra blob fee goes through a separate
helper at 0x44fa950. census.json includes helper FDEs, destinations,
key bytes and sites, frame bytes and individual object operand records.

## Implementation and comparison

The MIT probes RE-011-i3918-evm-vec-price-2331e60 and
RE-011-i3918-evm-vec-dynamic-23326f0 pass native u128 references.
adapt() retains their layouts and substitutes fees.rs at the fee boundary.
It passes a temporary low and high word pair whose alignment is eight.
A native u128 temporary instead gave 1172 bytes for Legacy, one unmasked
difference in EIP-2930 and two each in the three dynamic writers.
The pair models the observed copy and alignment. Neither the exact
Rust type nor the numerical meaning of each word follows from these
instructions alone.

Two separate object builds match. Of five disjoint FDEs, zero match raw
and five qualify outside relocations. 4,853/5,258 bytes agree raw and
4,810/4,810 agree outside 93 PLT32 calls and 19 PC32 key addresses.
Only four-byte object fields with addend -4 are masked. The comparator
checks call roles, one-to-one bindings within each function and exact
literal contents. bodies.bin holds unmodified STT_FUNC bytes in table
order followed by the access field. CFI matches except the CIE and initial PC references in the
60-byte Legacy frame and four 68-byte frames. There are no LSDAs.

## Shared access field

The four typed payloads call a sixth full FDE [0x44fc880,0x44fc94c)
at 0x44ede82, 0x44ed822, 0x44ee28c and 0x44ee9a6 respectively.
The object from RE-011-i3918-evm-vec-fields-233a4f0 matches
188/204 raw and 188/188 outside four relocations. This accounts for
a distinct target range from 0x233b630, using the same compiled body.
At writer +27 equal to 1 it appends fixstr accessList with two possible
reserve calls to 0x43bd910. All modes pass AccessList (PC32 at
0x44fc8d2) to the newtype writer via the PLT32 tail jump at 0x44fc8e3.
That target 0x419b120 already has a vendored-crates window.
The 48-byte FDE matches under the same exclusions, with no LSDA.
Only the five payloads are new registrations. The access field independently
checks node115-dcopy-44fc880 on 34876bfa58.
Across six functions the totals are 5,041/5,462 raw, 4,998/4,998
outside relocations and six relocation-qualified comparisons.

## Reproduce

Run at repository root on Linux x86-64 with Python 3.12, pyelftools 0.33
and rustc 1.95.0. The harness builds tx.rs in temporary directories
using rustc +1.95.0 --edition=2021 --crate-type=bin --emit=obj -O
-Ccodegen-units=1 tx.rs. Only the independent Rust tests run, built
with --edition=2021 --test. No captured executable runs.

~~~sh
D=research/work-items/RE-011-evm-reth-fees-44ecc50
objdump -d -Mintel --start-address=0x44ecc50 --stop-address=0x44eeb45 artifacts/node/115/hl-node
python3 -B "$D/census.py"
(cd "$D" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
~~~

Use --write --register and make catalogue to regenerate from the base.
offline.log records ten tests including zero, u64::MAX, 2^64 and
u128::MAX, short and long extents, opcode and relocation corruption,
wrong field count, key spelling and two callback substitutions.
The leaf trace sinks constrain dispatch only. Final placement, helper
behavior, CIE, vtables and the full EVM denominator remain open.
No gate change. Next compare the 555-byte fee writer at 0x43c44c0.
