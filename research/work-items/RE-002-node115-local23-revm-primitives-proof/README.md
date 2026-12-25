# RE-002 #3929 · revm-primitives initcode limits at CREATE and CREATE2

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Revision `ab5ab1cd752a69267468105365b65860bedcd530`. EVM / vendored-crates.
Static analysis only. Which of the competing initcode constants does each
consumer select, and when do configured limits override it?

## Evidence

The [prior candidates](../RE-002-node115-revm-create-candidates/README.md)
supply handler names, opcode table leads and compiled Rust comparisons.
The new result separates the two spec inputs and resolves the override
order, overflow case and default selection. All addresses are ELF VAs.

| Opcode | R_X86_64_RELATIVE slot → entry | Default through status, exclusive end | Raw differences across full candidate |
|---|---|---|---|
| CREATE 0xf0 | 0x649f620 → 0x4f07ae0 | 0x4f07f11..0x4f07f31 | 110/1442 |
| CREATE2 0xf5 | 0x649f648 → 0x4f07460 | 0x4f07946..0x4f07966 | 116/1658 |

Each addend has one such reference in .rela.dyn. The assumed table base
is 0x649eea0 with eight-byte entries. The verifier reads both bodies
from .text, checks their hashes and the existing compiled.bin slice hashes
against research/byte-windows/dep-vendored-revm-create.json, then compares
raw bytes without masks. Each default block including its branch displacement
and status load matches 32/32 bytes of its respective revm-interpreter
41.0.0 ThinLTO candidate. No new build or full-body match is claimed.

## Observations and interpretation

At 0x4f07b8b and 0x4f07524, R15 (inferred initcode length) zero bypasses
this check. For nonzero lengths, the interpreter byte at entry RDI+0x1a9
must exceed 9 to enter the limit path. CREATE keeps RDI in R14. CREATE2
loads the byte into R9D at 0x4f07481. The following offsets use RSI, the
inferred context pointer. Field names are interpretations of access patterns.

1. Nonzero byte at +0x210 selects the qword at +0x218 directly, even if
   the second override is present.
2. Otherwise a qword tag of 1 at +0x200 selects twice the qword at +0x208.
   A set sign bit branches straight to charging before doubling. For unsigned
   lengths this has the same acceptance set as saturating the product to
   u64::MAX. For example, 2^63 passes every representable length here.
3. Otherwise XOR clears EAX and CMP/SETAE tests the **context** byte
   at +0x268 against 14 unsigned. SHL by 14 and ADD yield 0xc000 below
   14 and 0x10000 from 14 onward. This byte is read separately from the
   interpreter byte. Their equality at runtime is unresolved.

All three comparisons allow equality. With no overrides and the gate open,
49,153 fails at context 13 and passes at 14. At 14, 65,536 passes and
65,537 fails. These are static consequences of the branches. Failure
loads AL=0x35. Passing reaches 0x4f07be9 or 0x4f07589, where the code
multiplies ceil(length/32) by the qword at [[RSI+0x250]+0x60].
Passing this limit does not establish successful creation.

## Source constraint and limits

The MIT source under `src/node115-db/vendor/revm-primitives-41.0.0/`
belongs to the independent implementation. The log pins the SHA-256 of
Cargo.toml followed by src/{hardfork,eip170,eip3860,eip7907,eip7954}.rs
concatenated in that order. The repr(u8) enum gives Shanghai 10 and
Amsterdam 14. EIP-3860 doubles EIP-170's 0x6000. EIP-7954 supplies
0x10000. The alternative EIP-7907 value 0x12000 disagrees with the
observed upper default. These constraints support compatible semantics.
They cannot uniquely identify the target crate, version, features or
fork. Next trace writes to +0x268 and both option tags to determine
which cases the node configures. No ownership or gate changes.

## Offline replay

Tested with Python 3.12.14, pyelftools 0.33 and Capstone 5.0.7 in x86-64
Intel mode. Run from the repository root.

```sh
p=research/work-items/RE-002-node115-local23-revm-primitives-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

[Raw output](offline.log) includes both controls per handler. After
hash validation the verifier decodes in-memory copies with threshold
14 changed to 13 and separately JBE changed to JB. All four fail the
instruction checks independently of the hash and build comparisons.
