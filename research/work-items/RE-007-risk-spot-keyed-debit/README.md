# RE-007 #3916 · What key reaches the spot debit map at 0x22e6390?

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One first-party FDE [0x22e6390,0x22e6785), 1,013 bytes. The Rust symbol has
the same extent and all 861 bytes outside its 38 relocations are equal.
Relocation qualified. No gate change.

## Observations

The [risk inventory](../RE-007-node115-risk-function-inventory/) gives
the spot_clearinghouse/types.rs:159:50 Location. The verifier checks its
RELATIVE addend and the qtys Locations. ELF VAs throughout. A direct
call at 0x2c2620c in the FDE starting at 0x2c25160 passes a 21-byte
copy through R8. A pushed argument is unused here. The
[log](offline.log) includes the caller slice and both complete bodies.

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
carry. The [records](records.json) give each of the 38 operands with the
address observed in the target.

## Implementation and comparison

[split.rs](split.rs) adapts the repository's MIT spot-debit probe.
Balances and credits are inferred unsigned token wei. Six register
arguments, RandomState layout, table aliases and opaque entry return
slots remain ABI hypotheses. The hash, arithmetic and tracking are Rust
implementations. Forwarders for the other map operations, reporting
and metadata payout are unresolved. The tracker uses the same temporary
inline hint on the MIT L1Map entry as the earlier packet. The test
configuration substitutes fixed map rows, bypassing the hash.

Two clean builds agree on the body and RELAs. All 8,104 single-bit changes
of the target body are rejected, relocated bytes included. CIE and call
frame program agree up to DW_CFA_nop padding. Neither FDE has an LSDA.

An earlier version gave 1,044 bytes and an extent mismatch. The three
source changes described in the [previous debit](../RE-007-risk-spot-debit/)
(balance tested by value, tracker key by value, early-return first credit)
also apply here. One more was needed: the user lookup takes its key by
value and hashes that parameter. In both recipient lookups the copy for the
entry call then precedes the hash call (0x22e64f3 before 0x22e6511 and
0x22e65d1 before 0x22e65e8). The debited user is copied after its hash, at
0x22e63d8, in source and target alike. These shapes are inferences from code generation.

The debit object uses 16 units and -Clto=off. The helpers below come from
an object with rustc's default local ThinLTO. No claim of full linkage,
callee closure, matching data, vtable coverage or original dependency
versions.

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
From the repository root run the following offline checks. The locked risk
graph supplies tikv-jemallocator. Only Rust fixture tests execute. Nine
cover arithmetic, carry, sign, credit order, layout and tracker boundaries.

```sh
p=research/work-items/RE-007-risk-spot-keyed-debit
sha256sum -c "$p/MANIFEST.sha256"
for i in a b; do
    cargo +1.95.0 build --manifest-path src/node115-risk-question-rmp/Cargo.toml --release --locked --offline -j5 --target-dir work/ob-deps-$i
done
bash "$p/run.sh" >work/keyed-debit.log
diff <(sed -n '/^RE-007/,$p' work/keyed-debit.log) <(sed -n '/^RE-007/,$p' "$p/offline.log")
python3 -B "$p/register.py"
```

The map operations behind the opaque adapters, including the user
construction at 0x26f7480, remain open.
