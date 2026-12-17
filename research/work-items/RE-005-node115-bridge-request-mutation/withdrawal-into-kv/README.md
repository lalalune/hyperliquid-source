# RE-005 #3917 bridge withdrawal NoVoter diagnostic identity

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base d4011f578df4eb9ec4d63688c945d5df203ef133. From repository root

~~~sh
d=research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-into-kv
python3 "$d/replay.py" > /tmp/kv.log && cmp /tmp/kv.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: sibling withdrawal-no-voter traced two calls to 0x34affe0. This packet identifies that full 19-byte FDE as a rust-alloc dependency candidate using two independent build directories. No prior record at that address on the base.
- Test results: 11/19 bytes equal before relocation, 19/19 after resolving both operands. All 11 non-relocation bit flips and both wrong destinations fail. No masking, trimming or target bytes used for placement.
- Runtime logs: offline.log captures rustc 1.95.0, binutils 2.42, ELF bounds, both builds and raw comparison. The probes compile only. No captured execution.

## Interpretation

policy.rs defines an empty enum in a separately named crate based on the
observed diagnostic. probe.rs instantiates standard BTreeMap iterators
with two possible value layouts. No external packages or Cargo graph.
The type choices are witnesses, not proof of the original source types.
Default optimization inlines the diagnostic. LLVM inline threshold zero
isolates Handle::into_kv. The main caller extents still differ at both
settings, including 257 vs 316 and 221 vs 276 bytes at threshold zero.
An initial unpinned temporary-directory run selected 1.97.1 and failed
the core symbol check. Replay explicitly selects 1.95.0 for both crates.

The 71 compiler bytes occur once at rodata VA 0x797d20. The compiler's
panic_nounwind symbol agrees with node115-std-1680c90. The sole relative
GOT relocation for that destination is at 0x64e1f18. Applying S+A-P for
the literal and GOT slot to object offsets 4 and 15 predicts every byte.
Callers at 0x37c6576 and 0x37c9bfe independently land on the FDE start.
See sibling disassembly for the complete caller context.

## Controller candidate

record.json describes compiler.hex at decoded offset zero, length 19,
VA [0x34affe0,0x34afff3), dependency rust-alloc only. The hex is the
unaltered compiler section. Placement occurs in memory. No new first-party
coverage or gate proposed. Next isolate next_leaf_edge in both iterator
builds and check their two unwrap locations before considering placement.
