RE-009: IntoIter<String>::try_fold of a length-checked collect (0x3d3ae00)
==========================================================================

Result: <alloc::vec::into_iter::IntoIter<String> as Iterator>::try_fold at 0x3d3ae00..0x3d3af4b (331 B) is rebuilt
from source with rustc 1.95.0 and equals node #115 outside its relocation fields (317 bytes raw equal, 16 masked,
4 of 4 relocation destinations bound, see match.json). No field of rebuilt.bin is filled from the target.

Observations (static, from the binary)
- Single caller: the in-place collect 0x3d5ccf0 (not matched, see below), itself called once by try_process
  0x3d5c180, which has one caller; owner table: exchange lead. The function is on the staking part lists by address
  proximity only.
- Each 24-byte String is kept when len <= 10 (cmp r10,0xa / jbe; cmp r10,0xb / jb in the second copy of the loop).
  Otherwise the string buffer is freed, the residual Error at [r8+8] is dropped through 0x3d57b80 unless its u16 tag
  is 0x1a2 (418, the Ok niche, i.e. no residual yet), and the residual is set to tag 0x158 with 24 bytes copied
  from the registers that hold the last accepted String.
- 0x3d57b80 (842 B) is an exact copy of the registered Error drop 0x42320d0 (RE-001-i3925-vaults-error-drop).

Inferences
- The error type is that shared 112-byte Error (tags.rs copied unchanged), the rejection is the unit variant E344
  (tag 344 = 0x158). The 24 payload bytes are not data: the Ok(String) and Err results share one stack slot that
  ThinLTO only sees after the check is inlined late, so the stale String words are copied with the tag.
- The source shape is vec.into_iter().map(validate).collect::<Result<Vec<String>, Error>>() with validate a
  function in another module. The name validate and the 10-byte limit are model names for what the code does;
  the real function name and its module are unknown.
- Component exchange (caller owner), dependency rust-alloc (sysroot generic instance).

Build devices
- validate in its own module: with the check written as an inline closure the instance is 217 B and stores only
  the tag (control validate-inline-closure).
- users::d1..d4 give drop_in_place::<Error> more callers, d4 in the vec::into_iter unit, so try_fold calls the
  drop instead of inlining it (without d4: 1216 B, control no-into-iter-error-user). The 478 B candidate in the
  unmodified control is another try_fold instance of the same build.

Not matched: the in-place collect 0x3d5ccf0 (414 B). This build gives 418 B with an extra panic_in_cleanup pad
and the destination length computed before the drop loop; node #115 behaves as if <IntoIter<String> as
Drop>::drop (0x3d57ac0) were known not to unwind in that unit. try_process 0x3d5c180 builds at 339 B but copies the
error in a different store order.

Reproduce
    d=$(bash research/work-items/RE-009-node115-string-len-try-fold/build.sh $TMPDIR/sltf-out)
    python3 research/work-items/RE-009-node115-string-len-try-fold/match.py --object $d
    python3 research/work-items/RE-009-node115-string-len-try-fold/match.py --verify
    python3 research/work-items/RE-009-node115-string-len-try-fold/controls.py $TMPDIR/sltf-ctl

offline.log holds the commands and outputs of one such run. MIT.
