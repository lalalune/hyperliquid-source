# RE-007 #3916 · What key reaches the spot debit map at 0x22e6390?

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 65f1d5255b. One **unmatched** first-party FDE [0x22e6390,0x22e6785),
1,013 bytes against a 1,044-byte Rust symbol. No masks or aligned-byte
credit for the caller. No gate change.

## Observations

The [risk inventory](../RE-007-node115-risk-function-inventory/) gives
the spot_clearinghouse/types.rs:159:50 Location. The verifier checks its
RELATIVE addend and the qtys Locations. ELF VAs throughout. A direct
call at 0x2c2620c in the FDE starting at 0x2c25160 passes a 21-byte
copy through R8. A pushed argument is unused here. The
[log](offline.log) includes the caller slice and both complete debit bodies.

This resembles the [previous debit](../RE-007-risk-spot-debit/) in
arithmetic and distribution. It has **three separate hash calls**.
Each user lookup follows the same five steps. The tracker call follows
only the two recipient lookups.

| Role inferred from use | Target VA | First call | Other calls |
|---|---|---|---|
| Hash user | 0x2b6e540 | 0x22e63cf | 0x22e6511, 0x22e65e8 |
| Find entry | 0x26f8030 | 0x22e63f8 | 0x22e652d, 0x22e6604 |
| Materialize user | 0x26f7480 | 0x22e6400 | 0x22e6535, 0x22e660c |
| Token entry | 0x2dbba80 | 0x22e6416 | 0x22e6548, 0x22e661f |
| Materialize balance | 0x2423ae0 | 0x22e641e | 0x22e6550, 0x22e6627 |

The map at +0x370 supplies words at ledger +0x3a8 and +0x3b0 as the
first two hash arguments. RDX points at the address. At 0x2b6e5ac
EDX becomes 20 for the single writer call at 0x2b6e5b4. The hash
returns in RAX and becomes RDX for entry lookup. RCX carries a copy.
At 0x26f80c6 the bucket stride is 112. Vector comparisons read 16 bytes
at bucket +88 and four at +104 against key +0 and +16. PAND and
PMOVMSKB combine the comparisons before testing 0xffff. The lookup
thus compares the same 20 bytes as the hash input.

At 0x22e642d..0x22e6456 the wrapping sum of hold and requested must be
at least hold and at most total. Failure selects total minus hold with
a zero floor and diagnostic on borrow. A temporary hold increase precedes
the checked total debit at 0x22e6474 and hold release at 0x22e6481.
The first recipient requires a positive R9 pointee word, a nonnegative
second word and a nonzero tag at R8. The credit is capped by the paid
amount. The second path calls 0x3d4e900 via slot 0x64e4eb0 on the
remainder, tests for tag one, and uses address +8 and amount +32.
Both paths call 0x3c003c0 before crediting. The final remainder goes
through 0x2dbaf90 and 0x24247b0 at ledger +0x530. Credits saturate on
carry. The [records](records.json) pair the 38 reference operands by
role and order and retain all 24 target branch edges.

## Implementation and comparison

[split.rs](split.rs) adapts the repository's MIT spot-debit probe.
Balances and credits are inferred unsigned token wei. Six register
arguments, RandomState layout, table aliases and opaque entry return
slots remain ABI hypotheses. The hash, arithmetic and tracking are Rust
implementations. Forwarders for the other map operations, reporting
and metadata payout are unresolved. The tracker uses the same temporary
inline hint on the MIT L1Map entry as the earlier packet. The test
configuration substitutes fixed map rows, bypassing the hash.

Two clean builds agree on the body and RELAs. The caller uses different
registers from +0x11 and the object combines carry and comparison
flags where #115 uses LEA and two comparisons. Block positions and CFA
differ. No claim of full linkage, callee closure, matching data, LSDA,
vtable coverage or original dependency versions. No indirect vtable
call identified in the wrapper.

| Same-build helper | Raw equal | Four-byte RELAs | After placement |
|---|---:|---:|---:|
| Address hash 0x2b6e540 | 359/363 | 1 | 363/363 |
| Shared writer 0x2b41610 | 471/471 | 0 | 471/471 |
| Token tracker 0x3c003c0 | 1,037/1,085 | 13 | 1,085/1,085 |

Each placement uses the listed target address and object addend -4.
These are existing windows. The table provides no additional registration.
A generic slice consumer keeps the writer shared in the comparison build.
Replacing the single write with the standard array Hash implementation
produces 403 bytes and two writes, first the eight-byte length and then
the 20 bytes. This control distinguishes the key encoding even though
the ledger alias is unknown.

## Reproduce

Linux x86-64, rustc and cargo 1.95.0, Python 3.12 and Capstone 5.0.7.
From the repository root run the following offline checks. Build flags,
source hashes and commands are in [run.sh](run.sh) and offline.log.
The existing locked keyed-refresh graph supplies tikv-jemallocator.
Only Rust fixture tests execute. Nine cover arithmetic, carry, sign,
credit order, layout and tracker boundaries. The static verifier rejects
79 changes to references, branch displacements and route instructions.

```sh
p=research/work-items/RE-007-risk-spot-keyed-debit
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" >work/keyed-debit.log
cmp work/keyed-debit.log "$p/offline.log"
python3 -B "$p/register.py"
```

Next test whether the cap predicate can retain the unsigned LEA and
two comparisons across a crate boundary. The user construction at
0x26f7480 also remains open.
