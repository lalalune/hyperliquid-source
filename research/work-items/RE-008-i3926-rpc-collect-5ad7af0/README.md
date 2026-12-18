# RE-008 #3926 · Collecting boxed RPC requests

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
artifacts/node/115/hl-node. Can Vec::from_iter over the owning iterator
explain the second collection after 0x5b311b0, including the cleanup of
unconsumed requests? These are static Rust 1.95.0 comparisons. The probes
and captured binaries were never executed.

## Observations

The consensus server caller [0x5a79730,0x5a7b155) loads a count of two
at 0x5a7a23e, calls 0x5b311b0 at 0x5a7a262, and tests the result length.
At 0x5a7a285..0x5a7a2c4 the nonempty path passes four words to 0x5ad7af0.
The first two are the same buffer pointer, then capacity and the pointer
plus eight times length. The replay uses the [queue packet](../RE-008-i3926-rpc-queue-5a44eb0/)
to check the enclosing FDE, both calls and the consensus rpc.rs and server.rs
source locations. The general callee also handles advanced iterators.

* The comparison at 0x5ad7b0a takes the equal-pointer shortcut. Otherwise
  0x5ad7b2b compares (end-current)/8 against capacity shifted right by one.
  At or above that threshold, 0x5ad7bbc moves the remaining bytes down
  with memmove. Below it, the empty case skips allocation. A nonempty
  remainder reaches reserve at 0x5ad7bf3 with both layout arguments 8,
  then memcpy at 0x5ad7c10. Setting the saved end to current before
  0x5ad7b90 excludes transferred items from cleanup.
* 0x59d0e90 loops over eight-byte pointers between +8 and +0x18. It
  increments the index before calling 0x594bfe0 at 0x59d0ebc. On unwind
  the loop at 0x59d0f00 continues with the next pointer. Both exits
  release the original buffer if +0x10 is nonzero.
* The boxed cleanup at 0x594bfe0 checks +0x29f8, +0x29c8 and +0x29c2.
  It selects offsets +0x70, +0xe30 or +0x1c38 for the inner request at
  0x5958ef0. The box is freed with size 0x2a00. This occurrence inlines
  timeout handling, unlike the short 0x5b133d0 Box at the other site.

## Implementation and controls

[collect.rs](collect.rs) instantiates the standard library specialization
with the actual probe type from [request.rs](../RE-008-i3926-rpc-call-5b279e0/request.rs).
The constructor is only a type witness. The previous packet's unknown
fields, placeholder accessors and missing poll behavior remain unknown.
Consensus attribution follows the server path and the concrete request
destructor. No generic library coverage is claimed beyond these instances.

| Complete ELF FDE | Role | Size | Raw equal | Equal outside fields |
| --- | --- | ---: | ---: | ---: |
| [0x5ad7af0,0x5ad7c49) | SpecFromIter | 345 | 315 | 309/309 |
| [0x59d0e90,0x59d0f39) | IntoIter drop | 169 | 149 | 145/145 |
| [0x594bfe0,0x594c0e3) | Box drop | 259 | 228 | 211/211 |

The three unmodified Rust STT_FUNCs are concatenated in table order in
[bodies.bin](bodies.bin). [census.json](census.json) preserves every raw
difference, field offset, target destination and unwind site. The masks
are only the four-byte PLT32 and GOTPCREL fields with addend -4. The
checker follows the linked edge from unit 0 into unit 2 and selects the
Box symbol used by that iterator. The duplicate Box in unit 0 gets no
credit. Repeated references must agree. The observed destinations predict
every target byte. All three unwind comparisons include the object and
linked CFA and LSDA. No padding is masked.

[offline.log](offline.log) includes the disassembly operands and frame
comparisons. At 0x64df568 and 0x64df508 the checker resolves the actual
GLOB_DAT imports. It checks the free and cleanup slots separately. It
also compares the timer at 0x59564d0, sleep at 0x5952040 and scheduler
handle at 0x5953bf0 without adding windows. Each compared position is
flipped once, with a separate destination guard for relocation bits.
Both one-byte boundary changes fail. Raising the inline threshold to
300 yields a 319-byte collector. Increasing Tracked by a word leaves
the Box extent intact but changes offsets 10, 11, 70 and 236.

The reserve call at 0x5963a10 remains a boundary in this comparison.
The vector cleanup at 0x5b15ac0 is 152 versus 236 bytes here and has
separate evidence in the queue packet. The inner request at 0x5958ef0
is 1260 versus 1206 bytes. No substitution of 0x5b279e0 is justified.
The preceding producer, higher poll behavior and whole-node identity
remain open. No gate change.

## Offline replay

Reference tree 9657482a74. Bash, rustc 1.95.0, LLVM 22.1.2,
Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7. The MIT probe uses
the same allocator adapter and locked net-utils build as the request
packet. Unresolved allocator imports are permitted for static linking.
All compiler flags and the one-line type instantiation are in build.sh.

```sh
set -eu
p=research/work-items/RE-008-i3926-rpc-collect-5ad7af0
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in 1 2; do
    d=work/rpc-collect-5ad7af0-$i
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" > "$d/result.log"
    cmp "$p/offline.log" "$d/result.log"
    sha256sum "$d"/probe/main.main.*.{0,2}.rcgu.o "$d/result.log"
done
for span in 5a79730:5a7b155 5ad7af0:5ad7c49 59d0e90:59d0f39 594bfe0:594c0e3; do
    objdump -d -Mintel --start-address="0x${span%:*}" --stop-address="0x${span#*:}" artifacts/node/115/hl-node
done
```

Initial capture used --record. Both independent builds gave unit 0
43c6b110a3d64cb2230a9eea5d82dab5b51657d11d88eb3c21a31c856a5c1322,
unit 2 669afe1ae742e813987dccc0e6bb0e20e8c459783ddd4a6f85288a75a2b54241
and log 2236c57569c4321e28674378d58835f9b03b5ac9ff170ddc81b7a925bef1cf05.
