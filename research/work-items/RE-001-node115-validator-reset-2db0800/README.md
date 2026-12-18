# RE-001 #3906 · Clearing validator action maps

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 8fd44d014f. Both FDEs are foundation brackets.
Which of the two 304-byte vote layouts does this reset support?

## Observations

ELF VAs. Caller 0x28cd7a0 adds 0x4058 to r12 and calls 0x2db0800
at 0x28cf603. At 0x538ec28 and 0x5399a48 the callers 0x538cd30
and 0x5397b50 use r13 plus 0x4058 and 0x4bc8 and call 0x4dc0bd0.
The same callers also reset smaller maps in the [nested vote packet](../RE-001-node115-vote-reset-2db0900).

| FDE | Deque drop | Tree iterator drop | Raw |
| --- | --- | --- | --- |
| 0x2db0800..0x2db08f2 | 0x2501c10 | 0x2481cc0 | 222/242 |
| 0x4dc0bd0..0x4dc0cc2 | 0x5858d10 | 0x5251430 | 224/242 |

Negation overflow at +0x12 selects the tree. An absent root at +0x1e
clears the iterator state before its drop at +0x8f. The deque path
at +0x58 drops the live rows, then skips the sized free for capacity
zero. Both +0x66 and +0xc5 multiply capacity by 304. Identical 22-byte
writes at +0x94 and +0xd4 install [0,8,0,0] on return and unwind.

## Interpretation and comparison

Both ValidatorL1VoteAction and VoteGlobalAction have 304-byte rows
in the MIT [vote probe](../RE-001-node115-alt-vote-maps). Row size
alone cannot select the key type. The reset in reset.rs consumes
the existing validator layout, with a 176-byte key and 128-byte value
witness. Following both compiler call symbols recovers the same-build
VecDeque and IntoIter drops for this type. Their four complete target
FDEs agree outside fields, including the cleanup paths. This supports
the validator layout while leaving concrete value identity open.
The four helpers already have registrations and receive no new credit.

Two target FDEs share a single 242-byte compiler section. Zero raw
matches, 446/484 raw bytes and 444/444 outside ten four-byte RELA
fields. Three PLT32 and two GOTPCREL per body, all addends -4.
Check each destination, sized free at 0x64df4a0, resume import,
CFI, personality and LSDA. Reject shifted text, swapped call vectors
and every one-byte low-bit flip, including changed displacements.
Five rlib units in exploration gave 354 bytes for the reset. Four
reproduce the full comparison. See offline.log and census.json for
build inputs, hashes, bindings and exception records. No vtable
operand found. Original link layout, transitive drops and the full
foundation denominator remain open. Next resolve the Vote payload
drop against a concrete action tracker. No gate change.

## Reproduce

From the repository root on Linux x86-64 with work/ available and
the locked dependencies cached. check.sh builds twice in fresh
directories. build.sh uses the original vote probe Cargo.lock with
offline Cargo and rustc 1.95.0, four rlib and four ThinLTO link units.
It adds the reset and a retained function reference to a temporary
copy of the probe. No compiled probe or captured code executes.

```sh
y=research/work-items/RE-001-node115-validator-reset-2db0800
bash "$y/check.sh" >work/validator-reset-replay.log
cmp "$y/offline.log" work/validator-reset-replay.log
(cd "$y" && sha256sum -c MANIFEST.sha256)
```

For initial generation run build.sh with an output directory and
pass that directory and --write to check.py. Register through
RE-008-alt-state-decoders/census.py --packet "$y" --register and
run make catalogue.
