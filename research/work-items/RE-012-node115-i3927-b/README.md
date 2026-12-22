# RE-012 #3927 · Slow ABCI driver snapshot ownership

What does the profiled read at 0x4fbcb40 return to node.rs:652:42, and
who releases it on the apply path? Reviewed main bbe2705c14dd7463f0bea77a803a9b3f659015a0.
Linux x86-64 node #115 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The supplied lalalune #3927 remains valid on this checkout. The node-runtime
identity gate is false and the 2,250-byte reader still lacks a registered
body. Some numbers are stale (both bind rebuilds now show 2,429 bytes).
Assessment uses the supplied issue and local main only.

## Observations

RE-008-slow-abci-driver-recv-115 identified the get call but excluded its
body. RE-008-slow-abci-apply-115 followed the subsequent pool step.
RE-001-node115-alt-lock-local-placements rebuilt the wrapper. The new link
here is the 64-byte output across both wrapper calls, its two clone paths,
and the transition to driver cleanup, including exception table ranges.

* At 0x5a34dcc..0x5a34e18 let H be the pointer loaded from closure+0xa0.
  RDI is driver rsp+0x190, RSI H+0x140, RDX H+0x10, RCX rsp+0x40
  (three-word descriptor containing get), R9 the relocated Location.
  When [RSI+0x20] is zero, 0x4f1a01f forwards output, RDX and RCX as
  RDI/RSI/RDX. The scoped site at 0x4f1a81c reloads the latter two from
  +0x128/+0x130, uses R14 for output (saved +0x20, reloads at
  0x4f1a5ae/0x4f1a715), then calls scope release 0x4ecd950.
* Relative to S = H+0x10 the read word is +0x6a8, snapshot +0x6b0,
  profiling byte +0x6f0. The +0x128 nanosecond sentinel 1000000000
  separates the two copy sequences. In both, subtracting [S+0x6c0]
  from zero overflows only for 1<<63. That case skips cloning on zero
  length, has a null-root failure edge to 0x4fbd33c for nonzero length,
  otherwise passes root and height in RSI/RDX to 0x522c0f0 at
  0x4fbcc80/0x4fbcdb0. The helper recurses through +0x1c8, with leaf
  columns at +8 and +0xe4 stepping by 20. All other tags pass S+0x6c0
  to 0x584b8e0 at 0x4fbcdc9/0x4fbce03. Its allocation uses length
  times 40 and splits the input using head and capacity.
* offline.log traces four preserved outside words and four middle words
  through both stack layouts to the four final vector stores. Empty tree
  height is unconstrained. After the read release, sampling at 0x4fbd18e
  uses 50. The recorder at 0x4fbd21e receives S+0x28 and a copy of the
  descriptor, conditional on the second sentinel check and flag at +0xc0.
* Driver +0x190 is passed by address at offset +0x38 of the descriptor
  given to 0x4e47900, separately from the pool result. Normal cleanup
  at 0x5a34fb8 tests +0x1a0. The sentinel takes +0x1a8 to 0x5245460.
  Otherwise zero skips free and nonzero releases capacity times 40 bytes.
* The LSDA for get routes clone failures to 0x4fbd3d3 (subtract 16
  from the saved lock, conditional slow wake, resume). Later timing
  failure at 0x4fbcf81 drops the staged +0x80 first via 0x4f304b0.
  Post-release timing, sampler and recorder failures instead use
  0x4f31950, 0x4f32140 and 0x4f304b0 respectively, then resume.
  In the driver, get failure bypasses snapshot drop. Pool and apply
  failures land at 0x5a35204 and call 0x5a451c0 on +0x190. Greeting
  failure jumps there via 0x5a351fd. Tree drop failure bypasses a
  second snapshot drop.

## Inference and limits

The middle 32 bytes fit a VecDeque of 40-byte rows or BTreeMap of two
20-byte parts. Catalogue support comes from RE-002-node115-thinlto-constant-references
(tree clone), RE-002-node115-deps-wave-copies (deque clone), RE-002-node115-hashbrown-residual-containers-link
(tree drop), and RE-012-i3927-node-runtime-first-party-logic-wave7
(PadNicheVec40 drop). The compiled independent model reproduces field
offsets, niche and strides. Part types, outside word meanings, TLS paths
and actual use inside apply remain open. The model omits timing and
locking, inlines deque work and emits 1,442 bytes for snapshot. Its
release passes alignment 1 where the target clears EDX. No byte masks,
identity claim, registerable window or gate change. Next trace the
apply descriptor +0x38 inside the dispatched implementation.

## Evidence

Change types: non-ui

Test results: From repository root run
`bash research/work-items/RE-012-node115-i3927-b/replay.sh`.
Rust 1.95.0 (59807616e), Python 3.12.3, Capstone 5.0.7 x86-64 Intel,
pyelftools 0.32, exploratory GNU objdump 2.42. Script contains exact
build flags and test commands. make doctor ran on initial bf0aa9064,
make verify validated the artifact then failed the existing
tools/elf_index.py packet digest check. Full checks centralized.

Proof of change: check.py uses indexed FDE bounds, selected decoded
edges, RELATIVE addends and ULEB call-site tables. It propagates word
origins over selected move blocks with helper outputs abstracted and
compares compiled layout anchors. It does not execute target code or
prove all intervening control flow. Six projections and two Rust tests
pass. In-memory mutations of the deque call and final store fail
independently of the input digest.

Runtime logs: offline.log retains decoded bytes, comparisons, exception
ranges and controls. Only the Rust test duration is omitted.
