# RE-008 #3928 · CStaking JSON landing pads

Staking, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 4f1e2bfae5. Can the two builds that reproduce the
[clock slot paths](../RE-008-staking-clock-slots/) also explain the
exceptional control flow of the full map visitor?

## Evidence

The ELF VA range [0x1d793e0,0x1d7f619) has FDE 0x10aeeec and LSDA
0x1c742c. The E8 at 0x1e91f0b binds this visitor to the comparison.
All offsets below are relative to the target visitor or to the
compiled STT_FUNC. The earlier [JSON comparison](../RE-008-staking-cstaking-json-map/)
measured 97 call-site ranges in a 25717-byte candidate. Here both
sides have 90 ranges. Their boundaries and contents differ.

| Entire visitor | Target | Compiled |
|---|---:|---:|
| Bytes | 25145 | 25512 |
| Calls | 221 | 225 |
| Calls outside the ranges | 10 | 10 |
| Calls with pad zero | 4 | 4 |
| Distinct nonzero pads | 45 | 47 |
| Tail from first nonzero pad | +0x5ae2 | +0x5c02 |
| Tail bytes | 1879 | 1958 |

The probe's two extra nonzero pads correspond precisely to the
two conditional tree drops on the clock replacement paths. The
prior verifier checks the duplicate guard and both skipped branches
in each build before this comparison begins.

| Object call | Protected range | Pad | Old clock slot |
|---|---|---|---|
| +0x19f7 | [0x19ef,0x19fc) | +0x5e64 | RSP+0x1f8 |
| +0x1a9f | [0x1a97,0x1aa4) | +0x5e8d | RSP+0x1d8 |

Each of these ranges contains just that call. The pads save RAX in RBX,
write R12 and R15 into the slot, reload 16 bytes from RSP+0x190,
form the slot+8 pointer and jump to +0x5f2b for the final store.
The target counterpart of that shared store is +0x5d68. The two
other extra calls, +0xe3b and +0x1828, share pad +0x6143 with the
readers. Its target counterpart is +0x5fd4. These are static edges.
No panic or captured code was executed.

## Implementation and comparison

Use the independent Rust state model from the profile builds. Resolve
all 59 distinct call destinations. Six are GOT roles, one the unwind
PLT, 22 from the dispatch, 26 unique complete helper matches among
the direct callees and four via the child tree. Of 52 object-backed
helpers, 40 agree outside four-byte PC32, PLT32 or GOTPCREL fields.
The other 12 are dispatch pairings only. See the bindings in
[records.json](records.json) for symbols, hashes, masks and failures.
Names and roles are inferred.

The structural comparison keeps the full raw counts. Only when
pairing incoming call sets does it exclude the four calls above.
For each pad compare the action, unordered multiset of incoming
callee destinations and ordered depth-first traversal from the pad.
Model _Unwind_Resume and panic_in_cleanup as nonreturning. Preserve
registers, immediates other than RSP displacements and branch targets,
access widths, direct vs indirect calls, and distinct fallthrough
and taken edges. Follow single-successor edges through unconditional
jumps. Derive one consistent bijection of instruction offsets and one
of RSP displacements across all roots. Check the exception edge and
action of every paired cleanup call under the same pad mapping.

* All 45 nonzero target pads have unique counterparts. Across shared
  tails there are 353 distinct paired instructions, 36 calls, 57 stack
  displacements and 1723 bytes per side. Of those instruction pairs 285
  have identical bytes. The other 68 differ only in one four-byte
  field each. Of those fields 36 are real call relocations. The other
  32 are stack displacements in 14 LEAs, 10 MOVs and 8 CMPs. These
  are compiler layout differences and receive no relocation credit.
  Each pair has the same length and the same bytes on both sides
  of the field. The differences list retains both encodings and
  field offsets within the instructions. The slot pairing includes
  0x300 to 0x1d8, 0x2c0 to 0x1f8 and 0x320 to itself.
* For example +0x5d72 pairs with +0x5ed9, and +0x5d98 with +0x5eb3.
  The first target path jumps to the shared store, while the other
  falls through. In the object the jump is on the opposite path.
* Each side also has 42 bypassed jumps covering 156 bytes. These and
  the paired instructions account for the full target tail. The only
  remaining object instructions are the two six-instruction pad
  prefixes above, 79 bytes together. Raw tails and jump lists are
  retained. No equal-extent or registered byte claim follows.
* Keeping the four extra calls, swapping the clock cleanup for staged
  rewards, redirecting the first exception edge and aliasing a clock
  stack slot each fail the comparison. A changed opcode also fails. Both builds reproduce the record.

This checks ordinary successors within the cleanup paths and the
stated incoming groups. It leaves ordering and individual correspondence
of incoming calls, register values, aliasing across the whole visitor,
exact unwind encoding and semantics of the unequal helpers open.
No gate, registry or twin credit. Next isolate the conditions that
change tree-drop inlining without losing the two 845-byte helpers.

## Replay

From repository root, Linux x86-64, rustc 1.95.0, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. Reuse the two prior builds or
start with fresh names. Eleven library codegen units, ThinLTO import
limit 95, compiler objects only.

~~~bash
b=research/work-items/RE-008-staking
p=$b-clock-landing
for v in a b; do
  bash "$b-wei-reader/build.sh" "w82$v"
  bash "$b-cstaking-reader-paths/build.sh" "r82$v" "work/json5/w82$v"
  bash "$b-profile-rows/build.sh" "p82$v" "work/json5/r82$v"
done
python3 -B "$p/verify.py" work/json5/p82{a,b} >work/clock-landing.log
cmp "$p/offline.log" work/clock-landing.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
