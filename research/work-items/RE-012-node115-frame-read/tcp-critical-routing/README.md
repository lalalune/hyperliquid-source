# RE-012 | Trace the node #115 TCP over-limit alert through the critical-message filters

Component net-utils (transport). Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `dddf1758cb918c3bdbd05fb854217fa69ada01d7`. Addresses are linked ELF virtual
addresses before load bias. All analysis is offline.

## Which over-limit reads reach the critical-message state?

The [frame reader](../README.md) separates the returned error from an
alert with the connection description. Both reconstructed readers currently
discard alerts. Calling a sink for every oversized frame would also be
incorrect. This packet follows the two caller records into the wrapper and
locates the suppression decision before the state access. It extends the
[source coordinate](../../RE-001-node115-loc-edge-5ab4cd5/README.md) and
[state writer](../../RE-001-node115-crit-msg-state-configure/README.md) results.

## Observed inputs and branch decisions

* Both unsigned header comparisons at 0x5ab4bfe and 0x2b7903f take JAE
  for limit >= length. The other arms zero the first qword and bytes
  +16 through +21 of their argument objects, based at RSP+0x200 and
  RSP+0x210 respectively. Bytes +8 through +15 are **not** assumed zero.
  The call sites load distinct locations, each resolving to
  `net_utils/src/tcp/read.rs`, line 35, column 13. Both use template
  0x445e7d and call through the same relocation at 0x64e0b18.
* At 0x150b310, R13 keeps RDI. The wrapper samples time before filtering,
  then reads the six bytes. The zero at +19 bypasses the earlier
  0x8000c000 inclusion mask entirely. At 0x150b3b4, FS[-0x638] equal
  to zero skips the next filter. When this byte is nonzero, the path
  through 0x64e0918 reads a state word at +0x50 and selector at +0x48.
  On the slow path 0x150b5cb calls the initializer and reloads the selector.
* The fast and returning slow arms both use an unsigned upper bound of
  26 before BT. A set bit of 0x04193dc6 branches on carry to the return
  at 0x150b91b. The excluded selector bytes are **1, 2, 6, 7, 8, 10,
  11, 12, 13, 16, 19, 20 and 26**. High bytes bypass the test. For
  example 33 does not alias bit 1.
* Zero bytes +20, +21 and +17 bypass two further tests and the BUG
  prefix. The null first qword takes 0x150b481 to 0x150b72c instead
  of the alternate object at 0x64efe50. The selected label is
  `crit_msg_state`. On the ordinary available-state arm the wrapper
  passes the message, three flag addresses, location and timestamp to
  0x154bec0 at 0x150b81c with RCX=1. The state payload address is
  0x64efed0 and its initializer slot 0x64efeb8 resolves to 0x150c020.
  See [initializer evidence](../../RE-015-alert-tracker-init-115/README.md).
  Regardless of early return or normal continuation, the next instructions
  in both callers begin constructing their separate returned error.

## Inference and controls

An offline consumer can distinguish a suppressed alert from a candidate
for state processing without attributing names to the selectors. The
replay decodes the fast filter directly from the pinned bytes, compares
both TLS cases for all 256 selectors with an independently enumerated
decision table, and rejects corruptions of the bound, bitmap, carry
direction and destination below the digest check. The table covers this
one filter, not the entire wrapper. The nonzero state-word call may fail
to return. Reaching the state does not prove emission, logging, repeat
policy or delivery. Next trace the closure through 0x154bec0 using these
specific flags and location. No global service or delivery stub is added.

## Replay

From the repository root with the pinned LFS object and GNU binutils on PATH.
The [target transcript](target.log) retains the selected instructions and bytes,
the containing unwind ranges and relocation destinations. Tool versions affect
disassembly formatting. No machine-code similarity metric or masking is used.

```sh
mkdir -p work
python3 -B research/work-items/RE-012-node115-frame-read/tcp-critical-routing/replay.py > work/alert-target.log
diff -u research/work-items/RE-012-node115-frame-read/tcp-critical-routing/target.log work/alert-target.log
```

Python 3.14.7 / GNU objdump (GNU Binutils) 2.47.20260726. No captured program was executed.
No component gate changes or whole-parser or whole-node equivalence claims.
