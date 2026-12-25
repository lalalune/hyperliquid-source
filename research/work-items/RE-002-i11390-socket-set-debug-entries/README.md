# RE-002-i11390-socket-set-debug-entries: DebugSet::entries over a BTreeSet<SocketAddr> matches outside relocations

Issue #11390 (rust-core). Target node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Claim status: observation (byte comparison of one complete FDE); the build context is inferred.

## Result (from [offline.log](offline.log))

`0x25f8160..0x25f8437`, 727 bytes, 647 raw-equal, component foundation, dependency rust-core:
`<core::fmt::builders::DebugSet>::entries::<&SocketAddr, btree_set::Iter<SocketAddr>>`, rustc 1.95.0. Its caller is
`0x2337670`, the `Debug` of that set.

The packet script of [RE-001-i11390-p03-ipv4-set-debug-entries](../RE-001-i11390-p03-ipv4-set-debug-entries/README.md)
decodes every field from #115. All 13 function references (`btree::map::Iter::next`, `SocketAddrV4` and `SocketAddrV6`
Display, `PadAdapter::write_str`) go to a #115 function equal to the rebuilt callee, and the 7 string and vtable
operands are equal.

## Inferred

`Iter::next` has to stay out of line, which depends on the split into codegen units. The harness is the one of the p03
packet with another element type, and keeps its devices for that (modules `sized` and `lists`, trait `Fill`, 4 units).
They set unit sizes and are no claim about the node's source. At the other counts tried (1 to 3, 5 to 8, 10, 12 and 16) no body of 727 bytes appears.
No link was made and no gate is requested.

## Reproduce

Rust 1.95.0, std only, no download, nothing is run.

```sh
d=research/work-items/RE-002-i11390-socket-set-debug-entries
sh $d/build.sh work/socket-set
python3 -B research/work-items/RE-001-i11390-p03-ipv4-set-debug-entries/packet.py --packet $d \
    --verify work/socket-set/objs
python3 tools/run_tests.py --only test_i11390_socket_set_debug_entries_115.py
```
