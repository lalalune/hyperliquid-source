# RE-008 #3926 · Wide quorum stable sort recursion

Consensus, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 90f1bef6f97edb57a2eab2f173144098765d3495. MIT replay, upstream
Rust licenses retained. Static offline comparison only.

## Reproduce

From repo root with Python 3.12.3, pyelftools 0.33, Capstone 5.0.7,
GNU ar and rustc 1.95.0 (59807616e). Same direct sysroot builds
as quorum-grow-link, no Cargo dependencies added.

```sh
export PYTHONPATH=work/elf3926
p=research/work-items/RE-008-node115-i3926-pair-a
q=$p/quorum-drift-cycle
w=$(bash "$p/quorum-drain-archive/build.sh")
bash "$p/quorum-grow-link/build.sh" "$w"
python3 "$q/check.py" "$w" > "$w/drift"
cmp "$w/drift" "$q/trace.log"
```

## Evidence

The previous large sort edge at original ELF VA 0x22be3f5 ended at
GOT cell 0x64e4df8. The replay checks the complete growth trace and
opens the eight base objects in both ThinLTO archives, requiring
byte equality across builds. The wide projection relocation +0x652
resolves to driftsort_main in base.5. Both original bodies are in
trace.log. Source 317 and target 326 bytes at 0x4f3cef0 differ in
extent. No aligned comparison. The source calls drift at +0xde,
the target at 0x4f3cfb0.

The base.1 drift body agrees at 1719/1763 raw, 1763/1763 after
S+A-P placement at 0x4f67a40. All eleven GOT operands are accounted
for without masks. Individual flips at all 1763 positions fail.
Its source FDE has 80 bytes versus 76 at 0xf38768. Both use the
same CIE contents. The range and common unwind program agree,
with four additional trailing zero opcodes in the source record.
Keep the frame mismatch open.

Four drift calls use 0x64eb418, resolving to quicksort at 0x4e775f0.
The base.2 quicksort calls itself via that same symbol and returns
to drift via the same definition at the call corresponding to
0x4e77b4d. The two panic locations and message agree, including
path relocations. Swapping the locations fails comparison.

## Negative result and limits

Quicksort agrees at 1263/1463 raw and 1316/1463 under the indicated
candidate placements. Its 147 differences start at +0xda and end
at +0x19f. At +0x109 source loads r8 from rsp+192 for eight bytes
before calling median3_rec at +0x111. Target calls 0x4e65cd0
immediately at +0x109. The preceding three moves and following
return move agree. The last 1047 bytes agree at original offsets.
No realignment, masks or credit for partial functions.

No new registration or gate. Existing dependency comparisons use
other source contexts. The mismatch is specific to this quorum
archive. Quicksort unwind identity, helper bodies, dynamic imports
and collector identity remain open. Next compare the median callee
ABI and determine whether the extra argument survives in its body.
