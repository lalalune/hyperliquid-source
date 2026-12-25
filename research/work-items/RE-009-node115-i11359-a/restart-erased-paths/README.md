# RE-009 #11359 · Do both restart tails release the erased value alike?

ABCI / storage, Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 15338cd7f2ddeb945d9ef4ecb9793a6fb7d9c099.

## Evidence

The [route comparison](../restart-cleanup-routes/README.md) left the
indirect call arguments open. Its offset 2305 denotes the protected
range start. The call itself is at 2308, after the argument move.
For each 3451-byte FDE at ELF VAs 0x18802e0 and 0x4854da0 follow
the normal suffix from +2278 and the pad at +2544. All offsets
decimal unless prefixed. Compare to the complete helper at 0x3cf0200
whose [Rust comparison](../restart-erased-body/README.md) checks
both slot 0x64df4a0 and resume PLT 0x63f0a50.

offline.log records raw instruction bytes, field and tracker references,
path offsets and symbolic traces. RBP receives RDI at +14 and is saved
to stack +0x70 at +400 with reloads at +576 and +2133. Treat RBP at
the suffix as the owner base. The earlier indirect jump prevents an
all-path proof of this provenance. The inline code reads data at
RBP+0x2758, then metadata at RBP+0x2760 only for non-null data.

## Implementation and comparison

Compare guards, metadata reads, indirect calls, unsigned release
expressions and exits. Discard caller-saved state on calls and follow
the LSDA row containing the final call byte for destructor unwind.
Assume SysV preservation and a returning release. This abstracts
prologue, stack effects and register choice. No byte masks or new
compiled windows. Seven of seven traces agree for each owner.

* Null data returns immediately.
* Absent destructor, normal destructor return and destructor unwind
  each split on metadata size at +8. Zero suppresses release in all
  three cases. Unwind resumes with the original exception in RDI.
* For positive size, metadata +16 supplies alignment. Both normal
  paths tail-jump with data, size and zero unless alignment exceeds
  size or 16, when EDX receives its trailing-zero count. Unwind
  calls with those same arguments before resume.

Changing either size load to read alignment, or making the unwind
unsigned greater-than comparison inclusive, changes the trace set
independently in each owner. These are static expression comparisons.
No feasibility claim for arbitrary metadata or alignment zero.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, GNU binutils 2.42,
rustc 1.95.0. Offline static analysis only.

~~~sh
p=research/work-items/RE-009-node115-i11359-a
mkdir -p work
for pair in restart-erased-body/compare restart-erased-paths/paths
do
    b=$p/${pair%/*}
    python3 -B "$p/$pair.py" >work/i11359-check
    cmp work/i11359-check "$b/offline.log"
    (cd "$b" && sha256sum -c MANIFEST.sha256)
done
~~~

## Results and limitations

No concrete vtable, trait name, whole-owner equivalence or checkpoint
acceptance established. No gate requested. Next resolve the indirect
branch before the RBP reloads and check owner provenance across joins.
