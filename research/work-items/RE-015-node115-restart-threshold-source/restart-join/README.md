# RE-012 #3927 · How does the restart child resolve its blocking join?

Node-runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a0fbb2f8e5b18142cb308a933da261f19726b190.
The previous receive-transfer test supplied an opaque child. Now
src/node115-restart-delay/src/child.rs implements Request::receive
for use inside timed_receive, with a supplied worker spawner and diagnostic
allocator. No shell or network activity.

## Reproduce

Run `bash research/work-items/RE-015-node115-restart-threshold-source/restart-join/replay.sh`
at repository root with assertions enabled. See [offline.log](offline.log)
for input hashes, versions, original VA disassembly, FDEs, relocations,
table records and dev/release results. Only rebuilt Rust tests execute.

## Evidence

* Parent 0x2aefed4 sets request byte 24 to 2 and child state to 0.
  Call 0x2aefef6 enters FDE 0x2a91280..0x2a915c0. The moved request
  stays at +32. The clone uses length as capacity, pointer 1 when
  empty, otherwise allocation and memcpy. The trailing byte follows it.
* Tables 0x603388, 0x603398 and 0x6033a8 select nested states at
  +160, +152 and +144. Initial entry reaches spawn 0x2b3c9d0.
  Nonzero join poll tag stores three 3s and returns AL=1. Three 3s
  resume at 0x2a913b2 with the saved handle, skipping spawn and clone.
* Ready releases the handle before testing the first payload word.
  Zero forwards the second word in R12, including null. Nonzero
  routes all three words through 0x2a90e10 and replaces R12 with RAX.
  The name at 0x451330 and template at 0x4304a5 supply two arguments
  separated by colon-space. The second formatter slot 0x64e1880
  resolves to 0x5ce1860, catalogued as Tokio JoinError Display.
  After conversion, the error payload can be dropped at 0x2a90e67.
  The two inner tags become 1, retained allocation is released,
  outer becomes 1, AL=0 and RDX carries the result to the parent.
* LSDA 0x255e40 routes join poll unwind through handle release,
  while fallback and conversion unwind skip that release. Outer
  poisoning follows retained cleanup. See also the existing
  [foundation comparison](../../RE-001-foundation-shell-wait-2c7fa40/README.md)
  and [child cleanup](../receive-child-drop/README.md).

## Implementation and results

Option and Result, String and the name of the flag field are interpretations.
Tests connect the child directly to timed_receive. Two texts, three
suspension counts and six exits exercise clone isolation, one spawn,
cancellation, poll and formatting panic, null, forwarded and converted
results. The handle drops before formatting and the result before the
second clock. All 36 cases and 11/11 crate tests pass per profile.
24 relative fields checked, 768 single-bit changes rejected. No byte
masks, new registration or gate. Worker semantics, concrete return type,
allocator, scheduling and double panic remain open. Next compare the
compiler-generated drop of this nested future at 0x2ac0140.
