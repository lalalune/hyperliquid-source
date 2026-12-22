# RE-001 #3906 · The collection captured by node_ip_updater

Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Revision `bf0aa906413e5f939677e90712503e713629347f`. MIT.

Which collection crosses the launch boundary and what does the consumer do
with it? [Prior launch evidence](../RE-001-i3906-b-node-ip-launch/README.md)
left the +0x20 branch and 0x521b4d0 open. The [drop study](../RE-001-node115-foundation-ip-drop/README.md)
and [linked alloc helpers](../RE-002-node115-hashbrown-collections-clone-link/README.md)
already establish individual bodies. New work joins two callers to the clone,
poll search, unwind drop and outgoing flag. The supplied lalalune #3906
foundation checklist remains valid in part. The registry already includes
0x3cc80a0, 0x4dced40 and 0x4f0f310. The 473-byte launcher and 3669-byte
poll remain open and research/progress.json has foundation identity false.
No independent hosting metadata was available offline.

## Observed edges

* Inside 0x2af0660 and 0x2cbbbe0 the calls at 0x2af26f0 and 0x2cbdd80
  pass RBX+0xe70 via R14 and RDI. RELATIVE slot 0x64e74a0 selects
  0x5a7e360. Relative to each outer RBX, the input triple therefore starts
  at +0xe80. At +0x20 from RDI zero bypasses cloning and clears output
  root and length. Height is unspecified there. Nonzero requires a non-null
  +0x10 root or branches to 0x5a7e4c8 (indirect call then ud2).
* 0x5a7e3b8 supplies RDI=RSP+8 result space, RSI=root, RDX=height from
  +0x18. Registered alloc clone_subtree 0x521b4d0 recurses on child zero
  at +0xe8 then children at +0xf0+8*i, stepping entries by 20 in both
  internal and leaf loops. Node allocations are 328 and 232 bytes.
  The prior linked witness compares raw 968/968 with no masks.
* Result root, height, count move to stack +0x70/78/80. The 320-byte
  memcpy from +0x30 makes them future +0x40/48/50. Handoff 0x15d6730
  receives vtable 0x64b8fa0 binding drop 0x5a3be70 and poll 0x5a7e540.
  The drop path at 0x5a3c1e6 and poll cleanup at 0x5a7e5e1 both select
  +0x40 for registered alloc BTreeMap drop 0x5242510.
* After the registered lock scope call at 0x5a7eb84, the poll reads
  +0x40/48. At 0x5a7eba2..0x5a7ec68 a null root misses. Each node has
  u16 count at +0xe6 and entries from +8. Slot 0x64dfb50 binds memcmp
  on stack +0xc0 versus entry, 20 bytes. Positive advances, zero hits,
  negative takes the current child index. Exhaustion takes index=count.
  Height underflow misses, otherwise +0xe8+8*index selects the child.
  The query buffer was populated from the first 20 bytes of a 24-byte
  row at 0x5a7e950..0x5a7e96e. Intervening calls receive its address.
* Result at stack +0x28 becomes byte +0x368 at 0x5a7ee05, adjacent to
  a zero byte. 0x5a7ee20 passes stack +0x180 to 0x5a8fd20, whose memcpy
  at 0x5a8fda5 takes 0xd00 bytes. The flag is therefore at input +0x1e8.
  Its eventual policy meaning and preservation across scheduling are open.

## Interpretation and limits

A BTreeSet of 20-byte keys fits the observed clone and membership ABI.
A map with zero-sized values also fits. No nominal key type, network
policy or source ownership of the entire caller follows. The Rust probe
clones before clearing its input. Replay compares membership against a
manual reduction of the decoded poll CFG using actual branch targets,
comparison width and output immediates. Synthetic sorted nodes cover
empty, single, full leaf, two child splits and a six-way height-two tree.
The 43 distinct child index sequences include the empty sequence.
This checks the reduction, not machine execution or the allocator.
The standalone Rust clone_subtree is 960 bytes against 968. No new
complete window qualifies for registration. Full poll, callback, TLS,
unwind and whole ELF equality remain open. No gates changed.

## Root replay

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc +1.95.0
(59807616e). Replay uses rustc +1.95.0 -O on probe.rs for the executable
and adds --crate-type=lib --emit=obj -Adead_code for object inspection.
Only the independent probe runs. Indexed FDE coordinates are checked
against the ELF's PC-relative start and range words. Raw excerpts, body
digests, four rejected operand mutations and two differential controls
are in offline.log. The changes are in memory only.

```sh
set -e
P=research/work-items/RE-001-node115-i3906-b
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/replay.py" > work/i3906-b-replay.log
cmp "$P/offline.log" work/i3906-b-replay.log
```

make doctor reported rustc 1.95.0. make verify passed target signatures
and imports then failed at the preexisting tools/elf_index.py packet
digest mismatch. Full suite and catalogue checks are centralized.
