# RE-012 #3927 · Restart receive transfer and clock boundary

Node-runtime, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base cc43053eec785fbbcbbc10eaab8e2f109a4ea95c.
Before this change the counter adapter required precomputed ready inputs.
This adds the two samples and intervening ownership transfer, linking
the [child cleanup](../receive-child-drop/README.md) to the parent paths.

## Reproduce

Run `bash research/work-items/RE-015-node115-restart-threshold-source/receive-transfer/replay.sh`
from project root with Python assertions enabled. [offline.log](offline.log)
records platform, tools, source and lock hashes, ELF ranges, relocation
and exception records, controls and Cargo outputs. Only rebuilt Rust runs.

## Evidence

Selected image VAs inside FDE 0x2aeaef0..0x2af0654.

* The format call at 0x2aefe60 lands at 0x2af048b on unwind and skips
  the capacity check. The successful 24-byte copy to +0xf0 precedes
  setting +0x11f. The first clock call at 0x2aefeae writes to +0x110.
  Its landing 0x2af0493 and the cold call landing 0x2af0408 converge
  at 0x2af0529. Only a live flag and nonzero +0xf0 reach release of
  +0xf8 through 0x64df4a0. The flag clears at 0x2af0561.
* Normal clock return clears +0x11f before copying the three words to
  +0x128, writing 2 to +0x140 and zero to child state +0x1c8.
  The poll at 0x2aefef6 tests AL bit zero. Pending stores nested tag 3
  and outer tag 3. Table 0x604294 entry 3 resumes directly at 0x2aefee7.
* Poll unwind lands at 0x2af056a and drops the child via 0x2ac0140
  before reaching the now inactive parent check. Ready preserves RDX
  across the same child drop, dispatches slot zero only for a nonzero
  word, then samples again. Both clock calls resolve to 0x1629690.
  Difference helper 0x162a290 receives new then saved stamp.
  The three cleanup landings for ready child drop, result dispatch and
  second clock skip the child drop and return to the flag check.

## Implementation and comparison

`src/node115-restart-delay/src/lib.rs` adds timed_receive using the
existing threshold crate's packed stamp conversion. Tests supply a child
owning a synthetic payload and an optional result with a drop effect.
Two pending polls precede completion or poll panic. First clock panic
releases the payload without transfer. Poll panic drops the child once.
Second clock panic follows result disposal. Both null and present results
at exactly 600 seconds drive the existing threshold reset and seven-second
timer from count two. The earlier +0xf0 payload differs from the later
+0x138 message. The test checks release order for both.

## Results and limitations

19/19 focused tests in each of dev and release. Seven LSDA rows and
seven relative operands checked, 224/224 bit changes rejected. No masks,
new byte registration or gate. This models drop order with supplied
clock, child and config results. It excludes formatter internals, cold
initialization, child scheduling, concrete result type and vtable, native
invalid date trap and enclosing cancellation. Next trace how 0x2a91280
sets +0xa0 and constructs the nullable ready result before returning.
