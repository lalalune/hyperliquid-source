RE-007 · p03 · consensus message drop glue 0x26b0c40 (transport)
=================================================================

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Addresses are ELF virtual addresses.

Result
------

One new window, 0x26b0c40..0x26b0fcb (907 bytes, the complete .eh_frame FDE): a compiled rustc 1.95.0 body with the
same length and identical bytes outside its 19 relocation fields (833 bytes raw-equal), from the probe in
probe/msgdrop at 16 codegen units (ThinLTO, opt-level 3, tikv-jemallocator 0.6.0). The function is compiler drop
glue (core::ptr::drop_in_place) of the consensus message that net_utils::tcp::typed limited_decode 0x27005e0
decodes. It is registered as component transport with dependency rust-core, next to the result destructor
0x26a97a0 of the same decoder (RE-012-node115-transport-consensus-decode). The types are layout stand-ins, not
recovered names, and the window is not first-party transport logic.

Relocation fields ([records.json](records.json), checked by tools/packet.py --check):

- equal, 13: the 6-entry jump table at 0x5f315c (each entry reaches the same offset in the function), the compiled
  Justification glue = node 0x26b1510 (443 bytes) and Tc glue = node 0x26afee0 (272 bytes), both compared in full
  from this build; BTreeMap::drop = node 0x246e3a0 (two cleanup calls); the Map glue = node 0x26aa790; _rjem_sdallocx
  (3), panic_in_cleanup (3), _Unwind_Resume.
- registered, 5: dying_next 0x2448aa0, 0x2447f90 (two calls), 0x2445350 and the tree drop 0x2474d20 are already
  registered windows (not credited here). The probe copies of these callees differ from the node copies in a few
  bytes each (records.json gives the detail), so this packet does not claim them.
- stand-in, 1: Arc::drop_slow is an extern stand-in n115_5a8e7c0; the node tail-calls it through the GOT slot
  0x64e4cb8, whose R_X86_64_RELATIVE addend is 0x5a8e7c0 (logged).

Observations (from the #115 bytes)
---------------------------------

- The tag is word 0 xor isize::MIN when word 0 is negative, else 2; a 6-entry table selects the arm (tag 6 needs no
  drop). Arm 0 releases the Arc at +8 and tail-calls drop_slow through the GOT. Arm 1 tail-calls 0x26afee0 at +8.
  Arm 2 frees a vector of 32-byte elements (capacity in word 0) and tail-calls 0x26b1510 at +0x18. Arm 3 drops
  nothing. Arm 4 drops one two-form map at +8 (96-byte rows, or a tree walked by 0x2448aa0).
- Arm 5: [+8] == 2 means none. Then, in order: a two-form map at +0x28 whose word 0 is MIN (tree, out of line
  0x2474d20), MIN + 1 (absent, skipping the next tree) or a capacity of 32-byte rows; a tree at +0x48 walked by
  0x2447f90; when [+8] != 0, a tree at +0x10 walked by 0x2447f90; a two-form map at +0x60 (tree walked by
  0x2445350, or 32-byte rows). The tag at +8 is reloaded from memory after the tree walks.
- Leaf sizes in the dying_next copies: 0x2447f90 232 bytes (key plus value 20 bytes), 0x2445350 and 0x2474d20
  320 bytes (28 bytes, matching the 32-byte rows), 0x2448aa0 1,032 bytes (20-byte key and 72-byte value).
- The only calls are three in 0x27005e0 (logged).

Inferences
----------

- Status (arm 5) is a struct whose first part is Option<(Map<Address, u64>, BTreeSet<Address>)> followed in drop
  order by Option<BTreeSet<Address>>, and then a Map<Address, 8-byte value>. rustc puts the explicit Option tag at
  +8 first because it has the larger niche. The two 28-byte trees are different types, because one drop is fully
  inlined (0x2474d20) and the other loops on its own dying_next.
- Build devices, each needed for the bytes: the Justification glue has a second use (a function pointer), so it
  stays a separate function as 0x26b1510 is; three IntoIter types have a second consumer (next()), so their
  dying_next stays out of line; Arc::drop_slow is extern so the call goes through the GOT.
- The reload of [+8] needs the glue parameter without noalias. The probe gets that by making the outer type !Unpin
  (PhantomPinned). Without it the glue keeps the tag in a register and is 891, 905 or 1,644 bytes at 16, 5 and 1
  units (tools/unpinned.sh, logged). What makes the real type lack noalias is NOT established; PhantomPinned is a
  stand-in for it.

Unknowns
--------

- The real names and the fields that need no drop (sizes only). Why the node parameter is not noalias.
- The probe callees dying_next and 0x2474d20 differ from the registered node copies in a few bytes; not examined here.

Reproduce
---------

    research/work-items/RE-007-node115-p03-consensus-msg-drop/build.sh $TMPDIR/mdout
    python3 -B research/work-items/RE-007-node115-p03-consensus-msg-drop/tools/packet.py \
        research/work-items/RE-007-node115-p03-consensus-msg-drop --rebuild --objects $TMPDIR/mdout/objects
    python3 -B research/work-items/RE-007-node115-p03-consensus-msg-drop/tools/packet.py \
        research/work-items/RE-007-node115-p03-consensus-msg-drop --check
    research/work-items/RE-007-node115-p03-consensus-msg-drop/tools/unpinned.sh $TMPDIR/mdun 16 5 1

tools/relnode.py here extends the shared copy with one check: a PC32 entry of a jump table whose symbol is the
section of the function under comparison must reach the same function offset as the node entry at that index.
Nothing captured was executed; no networking.
