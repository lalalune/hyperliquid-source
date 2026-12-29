# RE-010 — Clearinghouse quantity at `0x2a83ae0`

Can Rust reproduce the full 872-byte exchange function on Linux x86-64
node #115? **All 872 bytes match** after placing 21 ELF RELA fields.
The supplied seed differed in 292 bytes before placement and 223 after.
The [reconstruction](src/main.rs) differs in 84 bytes before placement,
exactly the 21 four-byte operands. The [offline log](offline.log) records
both hashes, nine tests and two isolated corruption checks.

## Evidence and scope

At base `bdf0209e0c6575b86b7744231799e5ca62c6ec45` the
[exchange inventory](../RE-010-node115-exchange-binary-inventory/open.tsv)
lists this entry as owned R4 probable, with an inferred Exchange receiver.
The FDE at `.eh_frame+0x4c84c8` covers `[0x2a83ae0, 0x2a83e48)`
(decimal `[44579552, 44580424)`). Addresses are ELF virtual addresses. The caller loads mode 2
at `0x2c64ab3` and calls this function at `0x2c64ad1` (`e8 0a f0 e1 ff`).
It tests tag `0x1a2` at `0x2c64ad6` and reads result +24 at `0x2c64ae6`. All Rust names, type projections and business roles are inferred.

1. The index is bounded by the length at +0x1340. The pointer at +0x1338
   addresses records with stride 0x510. A valid lookup drops the eager
   error tagged 0x156. Failure unwraps it at
   `l1/src/dex_registry/clearinghouses.rs` line 11, column 29.
2. Read the word at record +0x58. Look up a 20-byte key at receiver
   +0x1588. The deque has 208-byte rows with the value at +24. The tree
   compares keys at node +0x7f0 and advances values by 184 bytes. A hit
   requires a zero record word and nonzero byte at value +183. Otherwise
   return 0x15. A miss bypasses both restrictions.
3. Mode 2 gets a signed quantity from a helper. Explicit quantities with
   bit 63 set panic. Multiply positive values by 100 with unsigned
   overflow detection and use zero for nonpositive values. Overflow
   returns 0x106. Mode 1 requires the unsigned limit to cover the original
   quantity or returns 0x34. Mode 0 checks the scaled quantity against
   the receiver subobject at +128 and returns 0x106 on failure. Success
   writes the record word, scaled quantity and signed quantity at +8,
   +16 and +24.

| Role | Address or slot → destination |
| --- | --- |
| Error drop, deque search | `0x44e0810`, `0x24cd450` |
| Key comparison | `0x64dfb50 → memcmp` |
| Automatic quantity | `0x64e7160 → 0x4479470` |
| Limit and ledger check | `0x64e5078 → 0x446bdd0`, `0x64e64a0 → 0x3bf4fa0` |
| Unwrap failure, panic during cleanup | `0x64df6a0 → 0x1680c30`, `0x64df4c0 → 0x1680cab` |
| `_Unwind_Resume` PLT and jump slot | `0x63f0a50`, `0x64ee178` |

Both conversion panic records point to `l1/src/qtys/mod.rs` line 847,
column 1. The repeated sign check after the limit call cannot fail for
a valid request that passed the first conversion. The 40-byte LSDA at
`0x255514` matches rustc. The failed index unwrap lands at +0x34d,
drops the error and resumes unwinding. A second panic lands at +0x362.
Tests exercise the first unwind. The terminate path is checked statically.

## Code generation and limits

The key copy lives only through the map lookup. The two deque miss paths,
the account restriction and the multiplication overflow use
`std::hint::cold_path()`. The [build](check.sh) uses rustc 1.95.0,
edition 2021, optimization level 3, overflow checks, 16 codegen units and
`-Cllvm-args="-static-likely-prob=100 -likely-branch-weight=10"`.
These are reproduction choices. The original flags and frequencies are
unknown. With the likely weight set to 10 alone, the reload of the result
pointer followed the return. The static threshold puts it at +0x2b7,
where the success branch at +0x2b5 jumps over it (`eb 05`). The mode
spill is at stack +24 and the helper fields are at +0x21b, +0x26f and
+0x29d.

The comparison covers one function. The three external helper declarations
model call boundaries and [tests](src/tests.rs) use fixtures. Callee
bodies, destructor behavior, debug implementations and original source
locations remain outside the match. Panic references are assigned by role.
The next step is to validate those data objects and callees independently.
No inventory or milestone status changes.

## Offline reproduction

Use Bash, Python 3.10+, GNU utilities, a system linker and plain rustc
1.95.0 on x86_64-unknown-linux-gnu. Set `RUSTC` to the compiler path
or use the compiler on PATH. From this directory run

```sh
./check.sh /tmp/neon_758_hl/hl-node > /tmp/re-010-2a83ae0.log
cmp offline.log /tmp/re-010-2a83ae0.log
sha256sum -c MANIFEST.sha256
```

The [verifier](compare.py) reads the node as data,
checks the ELF and unwind records, symbols, panic operands and call targets,
and places only emitted RELA fields using destination plus addend minus
field address. Each byte counts. Two independent one-byte controls check
the exact added mismatch for a call opcode and a GOT displacement.

| Input or body | SHA-256 |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Target | `1740b869cca92bf20b46ea63e21dca780637bf64d29e64faabc5fe0a53664862` |
| Raw candidate | `19d5e793baa2d9645b781d6bce69d6ec9980d203c0f3fe55601704bab8854fe2` |
| Placed candidate | `1740b869cca92bf20b46ea63e21dca780637bf64d29e64faabc5fe0a53664862` |
