# RE-006 #3915 · Direct cleanup on price-level removal at 0x2dc9800

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source baseline c50f97b5a3 and this lane's
[removal probe](../RE-006-level-remove-2dcb770/README.md).
All addresses are ELF VAs. Static analysis only.

## Evidence

The #115 FDE at 0x11a57c4 spans [0x2dc9800,0x2dc9ca0). The caller
0x23d0600 passes a result slot at rsp+0x1d0 and a key address at rsp+0x98.
The call at +0x1cba is reachable from entry. The next instruction tests
the returned tag against 2. The same caller references book_orders.rs
137:44 and level.rs 32:54 through two relocated Locations recorded in
[offline.log](offline.log). These references, the 136-byte row stride and
the collector at 0x2343820 support the price-level specialization. The
original key type and names remain inferred.

* Tree search uses signed ordering at +0x5d/+0x61. Null root (+0x24)
  and exhausted height (+0x87) reach +0xe1, storing 2 on the stack.
  The length reload at +0xe9 leads back to +0x2ba. A compact miss
  stores 2 directly in the result at +0xa4 and jumps to +0x454.
* At +0x2ba..+0x2d6 conversion requires both the high-bit sentinel and
  unsigned length below 32. A tree with 31 rows converts even on a miss.
  At 32 it stays a tree. The root and count are cleared before collection.
* The exception table at 0x282434 maps the collector to +0x480 and the
  old iterator drop to +0x468. Only the latter installs the new deque on
  unwind. Its 19-byte install equals the normal path at +0x3fb.
  At +0x483 the saved qword tag is compared with 2. Equality skips the
  direct drop at +0x48d (0x2dda220). Both paths resume at +0x492.
  A second panic during cleanup goes to +0x49a.
* All 252 instructions are structurally reachable from entry or the three
  landing pads assuming returning calls. The related body at 0x2dcb770
  calls the Option cleanup at 0x2ddd410. The two unlinked builds agree
  through +0x482 and diverge at +0x483. These are distinct FDEs.

## Implementation and comparison

The verifier compiles the same independently authored MIT Rust probe as
the sibling. It puts the priority map before the ring, forces inlining of
demote_if_small and tells rustc that taking the tree payload leaves the
Large discriminant unchanged. Collection has no access to the exclusively
borrowed map. The only build change is LLVM inline-call-penalty=15 on the
rlib. This is a reproducible inlining hypothesis. It does not recover
the original flags. The default gives the sibling's 1,177 bytes. Penalty
16 keeps direct cleanup but yields only 1,071 bytes.

Two builds agree on the selected records. The relocatable section agrees
on 1,153/1,184 bytes. Seven PLT32 fields use observed direct destinations.
One GOTPCREL uses the unique RELATIVE slot 0x64df4c0 for panic_in_cleanup.
With S+A-P and A=-4 all 1,184 bytes match, without masks. CIE personality
0x5cad7b0, CFI and LSDA including padding agree after checking frame
references separately. [windows.json](windows.json) retains input hashes,
unlinked bytes, fields, bindings, frame data and helper comparisons.
[bodies.bin](bodies.bin) contains the single placed compiler body.
The verifier rejects truncation, substituting the sibling cleanup, bit
flips in all eight fields, comparison, stride, count, root, exceptional
install and cleanup changes, and damaged CFI and LSDA.

The same build matches 0x24c8ac0 raw and 0x26df950 and 0x24df610 outside
their compiler relocation fields. The collector (1,706 vs 742), iterator
drop (992 vs 1,030) and Level drop (210 vs 243) remain unequal in this
build. No helper credit. No component denominator, transitive data, vtable,
linker, whole-ELF or runtime equivalence claim. No gate change. Next
resolve the nested priority-tree destruction loop at 0x2480ed0.

## Reproduce

From repository root with work/ available, Linux x86-64, Python 3.12,
Capstone 5.0.7, pyelftools 0.33, rustc +1.95.0 edition 2024, -O,
overflow checks, four codegen units, rlib into ThinLTO staticlib with
saved objects. Direct rustc with the sysroot, no Cargo dependencies.
Neither compiled probe nor captured code runs.

```sh
p=research/work-items/RE-006-level-remove-2dc9800
python3 -B "$p/verify.py" --rebuild >work/direct-rebuild.log
cmp "$p/offline.log" work/direct-rebuild.log
python3 -B "$p/verify.py" >work/direct-replay.log
tail -n+2 "$p/offline.log" | cmp - work/direct-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial generation uses --write and shard registration uses --register.
