# RE-004 #3913 · Can a MessagePack bin payload insert a FeeTracker user?

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 0c49ae0447. Static offline analysis. All addresses are ELF VAs with
exclusive ends. No new registrations or acceptance change.

## Evidence

The two callers at 0x1a50308 and 0x3080f08 pass three words at rsp+0x98.
The first is the cursor, the second is the end (R9 from RAX+RCX), and the
third is zero. These are the only direct E8 callers found by the indexed
scan. Each visitor saves the end at rsp+0x68. It takes the unsigned minimum
of end minus cursor and 0x1084, then selects zero for a null cursor.
0x1084 is floor(1048576/248). The nonzero path allocates the index table
and shifts the capacity left eight for the separate bucket allocation.
This limit constrains the initial allocation. It does not reject long input.

The empty path passes a sentinel of 2 in R13D or R15D through a common
copy block, then jumps over insertion. On the nonempty path the counter
check against UINT64_MAX precedes the byte load. The initial count of zero
cannot trigger that panic on the first byte.

| Visitor | Tuple call | Always stores 2 | Error destination | Excluded hash and insert sites |
|---|---|---|---|---|
| 0x2b537f0 | 0x2b53970 | 0x264dfbd | 0x2b53bc6 | 0x2b53a97, 0x2b53abc |
| 0x46fb490 | 0x46fb5df | 0x380488d | 0x46fb803 | 0x46fb6f7, 0x46fb71c |

The helpers have no conditional jumps. SIL is zero-extended and paired
with tag 1. They use the invalid-type format at 0x44f07a. Expected
vtables at 0x6435090 and 0x646c650 have RELATIVE entries at +24 for
0x26a13d0 and 0x38db600. Both select the 17-byte text “a tuple of size 2”
at 0x5f3f54 and 0x7a0390. On normal return from error construction the
helper writes 2 at result+24. The visitor passed rsp+0xc8 and reloads
rsp+0xe0, so the error jump is taken for **every** first byte. The error
path copies 32 payload bytes to output+8 and sets bit 63 in an otherwise
zero first word. No second byte is consumed. This explains why a bin
containing a valid encoded array of pairs still fails.

The normal-flow traversal follows both successors of other conditionals.
It models calls as returning with the ABI preserved, omits exception edges
and uses the observed sentinel, counter and helper result at the three
decisions. Reversing the empty decision or allowing a successful tuple
and a subsequent nonempty decision makes the insertion sites reachable.
The traversal is a static check, with valid inputs and successful allocation
assumed. It does not establish behavior of arbitrary indirect callers.

## Compiled comparison

The [collection](../RE-004-fees-user-collection/) and
[insertion](../RE-004-fees-user-insertion/) builds already reported the
two negative comparisons. This replay connects the actual compiled
FeeUserState specializations across both boundaries, checks the operand
differences through the entire visitors and follows the result tag.

| Full FDE and post-ThinLTO STT_FUNC | Raw equal | RELA fields | Outside-field differences |
|---|---:|---:|---:|
| 0x1a4fdc0..0x1a50741 | 2291/2433 | 36 | 0 |
| 0x2b537f0..0x2b53dad | 1042/1469 | 36 | 281 |
| 0x264df50..0x264dfce | 107/126 | 5 | 0 |
| 0x30809c0..0x3081341 | 2289/2433 | 36 | 0 |
| 0x46fb490..0x46fb9fd | 862/1389 | 35 | 383 |
| 0x3804820..0x380489e | 107/126 | 5 | 0 |

Zero raw-identical bodies, four relocation-qualified bodies already
registered elsewhere, two unmatched. The four positives use S+A-P with
reviewed PC32, PLT32 and GOTPCREL destinations. The visitor diagnostics
also allow three opcode bytes for each GOTTPOFF relaxation to FS-0x450.
Target fields are checked at the corresponding instruction's displacement,
even when the source instruction begins at a different offset. The raw
outside-field counts exclude only the source field positions and those
TLS opcode bytes. Neither visitor qualifies for byte credit.

As a separate diagnostic, every decoded branch destination is compared
by instruction ordinal. RIP-relative operands are compared by address,
NOP encodings by operation, and register substitutions are explicit in
verify.py. The object selects zero before the minimum. For nonzero
cursor both computations take the same minimum. For null both give
zero since min(0,4228)=0. Since the bound is positive, testing the
selected length for zero before capping gives the same branch decision.
The comparison accounts for 31 changed instruction texts among 294
and 26 among 283. It is not a general register-liveness proof.
Both visitor CFI programs agree. The first LSDA matches bytewise, the
second differs at offsets 6, 10, 16 and 18. Both sets of 18 call-site
entries agree by instruction boundaries, landing pads and actions.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Python 3.12,
Capstone 5 and pyelftools. The existing scripts use locked offline builds,
8 and 16 codegen units respectively, overflow checks and ThinLTO. Only
independent Rust tests run. No captured binary or linked probe runs.

```sh
set -eo pipefail
for kind in pair collection insertion; do
    q=research/work-items/RE-004-fees-user-$kind
    bash "$q/build.sh" | diff -u "$q/build.log" -
done
p=research/work-items/RE-004-fees-user-bytes
bash "$p/cases.sh" | diff -u "$p/tests.log" -
python3 -B "$p/verify.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

comparisons.json preserves both raw images, hashes, symbols, unwind,
bindings, changed operands and failed offsets. Recreate with verify.py
--write. Both builds must agree. Twelve corruption checks cover the
counter initializer, tag, conditional jump, error marker and both texts.
The Rust checks include bin8/16/32 with all 256 byte values, empty,
truncated, 4227/4228/4229 lengths where encodable, and a valid row
directly and inside bin. Exact error rendering is a Rust expectation.
Formatter internals, allocation failures, source paths, jump-table
contents, transitive callees, indirect calls, data identity, whole ELF
and the component denominator remain open. Next isolate the timing of
inlining the fused iterator's size hint into the capacity calculation.
