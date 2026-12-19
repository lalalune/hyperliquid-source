# RE-010 #3924: std BTreeSet<Ipv4Addr> Difference::next (0x5344140)

- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: one complete .eh_frame FDE, 0x5344140..0x534432f (495 B), matches a rustc 1.95.0 rebuild in every byte outside
  its 7 relocation fields (467/495 raw-equal). It is upstream code (sysroot alloc), registered with component foundation
  and dependency rust-alloc like its caller and callee; it is not first-party credit.
- Static ELF reads and an offline build only; the node was not executed.

## Observations

- The function was on the action-dispatch-p02 part list by address proximity. The owner table
  (RE-001-node115-function-owners) classes it as a sysroot:alloc lead with one caller.
- Its only direct caller is 0x5b94720 (calls at 0x5b9473a and 0x5b948c0), already registered as node115-rsc-5b94720,
  the std monomorph Vec<&[u8; 4]>::from_iter(btree_set::Difference<[u8; 4]>). That caller is reached from 0x5345ca0.
- All seven calls in the body go to 0x5138db0, registered as node115-w20-sysroot-mono-5138db0
  (<btree::map::Iter<K, V> as Iterator>::next).
- The element comparison is a 4-byte big-endian compare (two bswap, then cmp), which is Ord for Ipv4Addr (octet order).
  [u8; 4] gives the same code; the harness uses Ipv4Addr. Which of the two the node's source uses is not decided here.

## Rebuild

harness/ is an MIT cdylib with no dependencies: one never-inlined function that collects
a.difference(b) into Vec<&Ipv4Addr>, as the node's caller does. Release profile: opt-level 3, overflow checks,
thin LTO, default 16 codegen units, CARGO_INCREMENTAL=0, -Csave-temps -Csymbol-mangling-version=v0.
The compiled Difference::next is 495 B; its 7 relocations are rel32 calls (addend -4) to the local
btree::map::Iter<Ipv4Addr, SetValZST>::next, and verify.py checks that the node's seven rel32 fields all reach
0x5138db0, an FDE start.

## Commands

- python3 research/work-items/RE-010-i3924-ipv4-set-difference-next/verify.py (replay against the node)
- python3 research/work-items/RE-010-i3924-ipv4-set-difference-next/verify.py --build (fresh offline rebuild equals rebuilt.hex)
- python3 tools/run_tests.py --only tests/test_action_dispatch_i3924_ipv4_set_difference_next_115.py

offline.log holds the output of verify.py --write (build command, comparison, relocation binding).

## Not covered

The caller 0x5345ca0 and the type that owns the set are not identified here.
