# RE-002 #11389 · MessagePack sequence visitors of the crit_msg_ignore and bug-alert-ack tracker files (partial)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Vendored-crates part 1 (issue #11389). No gate change. Companion of the JSON packet
[RE-002-i3929-p01-crit-ignore-seq](../RE-002-i3929-p01-crit-ignore-seq/).

This packet registers **4 relocation-qualified windows, 3,085 bytes** (2,899 raw-equal bytes; no window is raw-equal
in full, because each has relocation fields). They are serde_core 1.0.229 `VecVisitor<T>::visit_seq` instances over
rmp-serde 1.3.0 accessors, with T a first-party foundation record, so they are tagged component `foundation`,
dependency `vendored-crates`.

| #115 | bytes | function |
|---|---|---|
| 0x151c470 | 666 | `VecVisitor<Ignore>::visit_seq` over `rmp_serde::decode::SeqAccess<ReadRefReader<[u8]>>` |
| 0x151b530 | 956 | `VecVisitor<Ignore>::visit_seq` over `rmp_serde::decode::ExtDeserializer<ReadRefReader<[u8]>>` |
| 0x151ac80 | 689 | `VecVisitor<Ignore>::visit_seq` over `serde::de::value::SeqDeserializer<Copied<slice::Iter<u8>>>` |
| 0x151c160 | 774 | `VecVisitor<BugAlertAck>::visit_seq` over `rmp_serde::decode::ExtDeserializer<ReadRefReader<[u8]>>` |

The part-list labels of these entries (serde_core `Deserialize for alloy...` neighbours, futures-channel Sender::send for
0x151ac80) name neighbouring windows, not these functions.

## Source

`build.sh` copies the misc harness of `RE-008-alt-state-type-decoders` (the build that matched the element readers
`Ignore` any_inner 0x14aaab0 and `BugAlertAck` any_inner 0x14aeeb0), and adds the two tracker newtypes the node
reads (`CritMsgIgnores` is the name read_typed 0x15039e0 passes, see RE-001-i3929-crit-ignores):

```rust
pub struct CritMsgIgnores(pub Vec<Ignore>);
pub struct BugAlertAcks(pub Vec<BugAlertAck>);
// exercise_all, feature alerts:
let _ = black_box(rmp_serde::from_slice::<CritMsgIgnores>(b));
let _ = black_box(rmp_serde::from_slice::<BugAlertAcks>(b));
```

The build is the RE-008 one: rustc 1.95.0, release, ThinLTO, 16 codegen units, v0 mangling, `--features alerts`,
`CARGO_INCREMENTAL=0`, objects kept with `-C save-temps`, nothing linked. `match.py` is the matcher of the other p01
packets (unchanged copy); `packet.json` limits it to the four extents.

## Observations (offline.log, census.json)

- All four rebuilt bodies have the FDE length and equal bytes outside their relocation fields.
- Equal callees include the element readers: 0x151c470 calls the registered `Ignore` any_inner 0x14aaab0;
  0x151ac80 calls visit_u8 0x1509400; 0x151b530 calls 0x14fd470 and 0x14fd860, 0x151c160 calls 0x14fd3e0 and
  0x14fd8f0 (registered serde_core visitor methods); cleanup calls 0x152baf0, 0x152c550 and 0x152c7a0 are equal too.
- The only differing callee is `RawVec::<T>::grow_one` 0x14ca7e0 (6 references, all four windows), so the windows
  are relocation-qualified, not linked.
- References in total: 22 callees equal, 6 differ, 11 not in the build (allocator and unwind imports), 2 data equal,
  8 data not in the build, 1 Location equal below the crate root.
- Negative control: the unchanged RE-008 misc harness (`build.sh DIR plain`) gives 0 of the 4 windows.

## Unknowns

- The rebuilt `RawVec::<T>::grow_one` differs from 0x14ca7e0; why is not established.
- The registry labels of the cleanup callees 0x152baf0 and 0x152c7a0 name layout stand-ins from other packets.

## Reproduce

```sh
bash research/work-items/RE-002-i3929-p01-crit-ignore-rmp/regen.sh > work/cr.log
diff <(grep -v Finished work/cr.log) <(grep -v Finished research/work-items/RE-002-i3929-p01-crit-ignore-rmp/offline.log)
python3 research/work-items/RE-002-i3929-p01-crit-ignore-rmp/match.py --packet research/work-items/RE-002-i3929-p01-crit-ignore-rmp
```
