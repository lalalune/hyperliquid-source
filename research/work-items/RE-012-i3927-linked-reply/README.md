# RE-012 #3927 · Link the synchronous reply into the gossip caller

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7a00db50818fc1cc8f5866c11b848009fbb352dd`. All node addresses are ELF VAs.

The [caller comparison](../RE-012-i3927-gossip-reader-callees/) still reaches
a 500-byte decision stub. The [separate reply placement](../RE-012-i3927-rpc-reply-placement/)
reproduces the handler outside that link. This packet puts the reply into
the caller's own inspection ELF. It also replaces the two record writer
stubs and makes the cache payload shared by the reader of the round and
the destructor of a successful reply.

**The fixed-byte match uses scheduled LLVM IR.** This is an inferred
compilation model. Neither the full link nor the plain Rust handler is
byte-identical. No window, owner, gate or standalone node claim.

## One call site and two source configurations

[linked.rs](linked.rs) uses the existing RPC request, phase, reply, round
error, peer map and client pair. The first client Arc has a transaction
vector before its parent. The chosen round is word two of the certificate's
five-word field. The certificate, timeout fallback and optional certificate
select offsets 0x60, 0x58 and 0xe8 from the allocation base. The two time
fields of the [counter](../RE-001-node115-counter-owners/) lie at +0x158
and +0x160 in the 512-byte value, after the 24-byte shared wrapper.
The rate check uses a checked inclusive count and the vendored UTC clock.
The counter is unlocked before cache acquisition.

[stage.py](stage.py) retains the [six call boundaries](../RE-012-i3927-rpc-reply/).
The first compilation emits the node crate as a single codegen unit.
The second compiles the RPC task with its earlier ThinLTO profile.
Both use the same types, compiler, target, Cargo lock, flags for external
references and dependency directory. A differently named forwarding
method refers to the actual Rust symbol from the first compilation.
All probe binaries are inspected as data and never executed.

At 0x5a61539 the node's poll calls through slot 0x64ebfb0. In the
new link the field at task+2795 reaches the scheduled reply via its
own GOT. [link_check.py](link_check.py) follows that displacement and
requires agreement with the exact symbol and relocation. It verifies
the local clock, five unlock calls, three slow acquisitions, panic
entry, two constants, resume import and six delegates. The latter are
six-byte jumps to the named external boundaries. Peer snapshot,
membership, reset, charge, range and collection are scripted. No live
peer or allocator work is claimed.

## What matches?

| Compiler case | Bytes | Raw positions equal | Instructions | Unwind |
| --- | ---: | ---: | ---: | --- |
| [Previous layout](../RE-012-i3927-rpc-reply/) | 1,738 | 317 | 410 | differs |
| New Rust source | 1,728 | 1,356 | 409 | differs |
| Borrow the array before selecting the round | 1,729 | 1,575 | 409 | equal |
| [Scheduled object](reply.bin) | 1,729 | 1,665 | 410 | equal |

The borrowed-array variant has all 19 reference positions and the right
unwind, yet 90 fixed bytes differ. The scheduled object agrees on
1,653/1,653 fixed bytes. Its seven PLT32, ten GOTPCREL and two PC32 fields
are each four zero bytes. Placement for the earlier interpreter uses
known destinations. The new link resolves its own addresses. The raw
linked count in [offline.log](offline.log) depends on linker layout.

[The new comparison](functions.tsv) retains all previously matching
direct functions of this RPC graph and raises agreement from 36/46 to
37/46. The 5,096-byte caller and 531-byte handler drop retain their
original unplaced bytes and unwind. Decimal site offsets locate the
fields. The 95 direct references and a selection of deeper calls
give 59 distinct target addresses, 48 equal outside fields.

The 193-byte context destructor and the 251-, 100- and 100-byte release
functions for peers, log and counter agree in code outside fields and
in unwind. The writer and counter drops below them also agree at 360
and 425 bytes. The typed log uses the [existing record writer](../RE-012-node115-node-runtime-rejection-task/).
The clocked record entries are still 607 versus 634 and 646 versus 653.
The cache release is 299 versus 381 and the tree iterator 942 versus
938. The other seven differences are the codecs, TCP reader, delay,
slow lock and anyhow display. Layout names, opaque data and helper
internals remain provisional.

## Scheduling and controls

[The schedule](schedule.py) selects between the two existing certificate
pointers and moves the round load to each incoming edge. It separates
the low error edge and swaps the order of two independent result PHIs.
Three empty assembly templates constrain scheduling at the span check,
the two certificate pointers and the low error edge. They emit no
instructions and specify no registers. The choices were guided by
disassembly. There are no copied bytes, operand replacements or edits
to assembly. [The backend](backend.py) sends LLVM's output straight to
LLVM MC. A control first reproduces rustc's unmodified body, fields
and unwind. Symbol localization must preserve that information for the
scheduled object too.

The unmodified, borrowed and scheduled objects each pass 928 normal
cases and 30 fault cases using the prior interpreter. [A second replay](local_replay.py)
runs the interpreter on the final link's unmodified bytes at their
own addresses with its own constants, slots and unwind. Only event
labels are translated for the fault comparisons. It reaches all
410 instructions. Another 240 cases cross 2^32 and 2^63 with both
cache shapes and all three parent choices. The independent checks
cover calls, guard order, reset epoch, reply fields and double throws.
They model the callee under its inferred ABI. They do not interpret
the entire RPC task from the socket.

## Cache and formatter in the caller's own link

The original link and [59-row table](functions.tsv) are still required.
[owners.py](owners.py) then changes two compilation conditions in the
private harness. A second user keeps the drop of the cache's consuming
iterator out of line. The other retained users include iteration over
the signature map, the timeout certificate drop and a vector of quorum
certificates. The formatter build partitions vendored anyhow 1.0.86
into eight codegen units. These are compiler experiments. They do not
identify the source partition of the release.

The two controls rebuild one change at a time. The extra ownership
uses give 381 bytes for the cache release while the formatter remains
311. The partition change gives eight bytes for the formatter and
leaves the cache at 299. Both together preserve all 48 previous
matches and add two on the same set of 59. The direct subset rises
from 37/46 to 38/46. [The new table](owners.tsv) follows a further
16 distinct functions. Of the resulting 75, 63 agree outside compiler
fields and on unwind. The link uses the very same freshly compiled
reply object. Its full linked replay runs again.

The formatter at 0x1457050 has two incoming task references and jumps
to 0x1456ae0. Both site offsets and the three format streams are
checked. The cache path starts at the context release at 0x5a4c110,
field +21. Through 0x5a8eef0 the two arms reach the tree iterator drop
at 0x5250480 and the two ring slices at 0x57d76b0. Both reach the same
two Arc owners. The first calls 0x5a4fc50 on the parent at +40 and
0x5a59df0 on the optional proof at +392. The latter contains a second
parent and a final certificate. See the earlier [allocation comparison](../RE-001-node115-alloc-arc-drop-slow-payloads/),
[block release](../RE-008-node115-block-certificate-caller/block-release/)
and [tree model](../RE-008-node115-block-certificate-caller/tree-release/).
This is a linked ownership comparison. No duplicate window credit.

[cache_release.py](cache_release.py) interprets each release graph
at its own ELF addresses, on synthetic memory. The first 1,494 inputs
vary empty, contiguous and wrapped rings, allocated and absent tree
roots, one- and two-level caches, shared strong owners and weak counts.
Another 288 vary the simple and timeout parents, optional proofs and
storage of signature maps. For every input each graph must satisfy the
independently enumerated deallocation order, sizes, flags and final
counters. Child keys and signatures are opaque. Only ownership metadata
is needed. The allocator is a recorder at the verified imported slot.
There is no signature check or concurrent execution. Seven changes in
the interpreter's private view of the compiled probe must fail through
event or counter mismatches. Decoder errors cannot qualify.

Three new functions remain different. At 0x51da3a0 and 0x51dda90 the
iterators are 942 and 922 bytes versus 938. At 0x524e570 the timeout
tree drop has the same length but differs at 14 fixed positions. The
release runs exercise these three routines, including tree ascent,
without giving them byte credit. The continued difference at 0x51e8720
belongs to the other iterator. The linked allocator and six reply
delegates remain external. No claim about the rest of the executable.

## Reproduce

Linux x86-64, Rust 1.95.0 with its bundled LLVM 22.1.2, LLVM MC
18.1.3, GNU objcopy, Python 3.12 and Capstone 5. Run from repository
root with the pinned image installed. Allow user, mount and network
namespaces. The script binds the checkout read-only in a private
namespace with a temporary build directory. All Cargo inputs are local.

```sh
bash research/work-items/RE-012-i3927-linked-reply/replay.sh
```

The original packets remain unchanged. The log preserves failed
experiments and the final controls. The inherited inspection graph
still permits unresolved allocator and delegate symbols. It is never
a runnable service.
