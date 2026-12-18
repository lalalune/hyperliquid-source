# RE-007 #3916 · ReferenceOracle cleanup at 0x30302e0

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 1c43640a72. Does the other MessagePack reader destroy
the same four-field value as the one at 0x1b258c0? The complete rust-core
drop instantiation qualifies. Only this dependency receives a window.
No gate requested.

## Observations and interpretation

All intervals are ELF virtual addresses with exclusive ends.
[offline.log](offline.log) records the complete caller comparison, call
slices, raw cleanup bytes, decoded unwind rows and child controls.
The reader [0x323a950,0x323cf32) calls the [second sequence
visitor](../RE-007-risk-reference-oracle-bin/) at +0xfb0. At +0x1efc
and +0x236c it forms the same stack address, rsp+0x110, in rdi.
Both 0x323c854 and 0x323ccc4 call [0x30302e0,0x30305e4). The second
call follows a save of rax in rbx on the exceptional path.

The callee starts with the tracker map. Its tree branch calls 0x39371d0
at +0x1f. The deque path calls 0x4532720 at +0x70 and +0x7b and
again at +0x29f during cleanup. The three remaining loops call
0x3905a40, 0x3910260 and 0x39109c0. The landing pads call 0x3031880,
0x3032e70 and 0x3030230. Each of the latter three helpers calls the
corresponding iterator in that order.

The independently built ReferenceOracle drop accounts for all these
calls. The field model assigns the loops to user time, configuration
changes and error-duration guards. The last loop replaces the tail
jump to a tree destructor in the [544-byte variant](../RE-007-risk-reference-oracle-messagepack/).
This supports a common layout. The iterator bodies and original
type identities are still uncertain.

## Reproduce

Run from the repository root on Linux x86-64. The build uses local
pinned sources, the [SpotClearinghouse lock](../RE-007-risk-spot-clearinghouse-sequence/Cargo.lock)
and the same MIT harness and allocator feature choice as the other
MessagePack reader. [run.sh](run.sh) adds [retain.rs](retain.rs)
to that reader's Rust probe. The additional iterator roots are the
validator/value and key/guard maps. Output stays in work/. The
compiler saves objects and uses true as the linker. No captured
executable or built probe runs.

```sh
p=research/work-items/RE-007-risk-reference-oracle-guard-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" >work/ref-guard.log
cmp "$p/offline.log" work/ref-guard.log
python3 -B "$p/register.py"
make verify catalogue-check
```

## Comparisons and limits

Rust 1.95.0, opt-level 3, 16 codegen units, checked overflow, ThinLTO
import limit 65. The validator iterator alone at limit 80 yielded a
671-byte candidate. Keeping both iterators at 75 recovered the length
but left an 822-byte helper for the 308-byte slice drop. At 65 the
slice also qualifies. The original compiler options remain unknown.

* Two builds agree on the reader, cleanup, child code, symbols,
  relocations and frames. [records.json](records.json) stores full
  names. Replay compares Rust hash and LLVM suffix identities in
  order of first use across checkout roots.
* [drop.bin](drop.bin) has 708/772 equal raw bytes. All 700 bytes
  outside 18 four-byte PLT32 or GOTPCREL operands agree. Eleven
  bindings, each with addend -4, reproduce all 772 bytes under
  S+A-P. Both GOT destinations and the unwind jump slot are checked
  against dynamic relocations. FDE 0x11ceda8, LSDA 0x29a85c, nine
  call-site rows, CIE, personality, CFA, filters and types agree.
  Each single-position low-bit flip, all 18 wrong symbols and both
  one-byte shifts fail placement.
* The sequence visitor, slice and three landing-pad drops qualify
  with unwind comparisons and 25 shared references. At 0x39371d0
  the tree drop is 1,049 vs 1,065 bytes. The first iterator differs
  in 769 unmasked bytes and the last two are 958 vs 938. No child
  or caller is registered here.
* The parent has 51 exception rows in both builds. The reconstruction
  spans 9,507 vs 9,698 bytes. Its 0x418 frame is 16 bytes smaller.
  At +0x173 the target copies two bytes from rsp+0x80 and +0x81 to
  +7 and +8. The call to 0x3319ce0 at +0xa83 returns the configuration
  candidate. At +0xafa through +0xb08 each byte from +0x118 and +0x119
  is saved twice. The candidate build saves the corresponding bytes
  once at +0xaf6 and +0xafb. Next trace these values through the
  missing-key paths, including the reloads at +0x10b8 and +0x1246.
  Transitive calls, data, original linking and whole-image identity
  remain open.
