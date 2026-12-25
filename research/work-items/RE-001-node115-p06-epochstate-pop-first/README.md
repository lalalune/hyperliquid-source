# RE-001 #3906 · L1Map::pop_first on the staking epoch map (0x3ceb2f0)

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. All addresses are ELF virtual
addresses. The node was only read, never executed.

## Result

One complete #115 function, the FDE 0x3ceb2f0..0x3ceb599 (681 B), matches
`L1Map<u64, EpochState>::pop_first` compiled from [probe/src](probe/src): 660 of 681 bytes are
raw-equal and there are no differences outside the six relocation fields. 38 one-bit changes and one
one-byte shift are rejected. All numbers are in [offline.log](offline.log); per-field records are in
[records.json](records.json).

Relocation fields: `_Unwind_Resume` and the GOT slot of `core::panicking::panic_in_cleanup` resolve
equal. The other four are calls to registered windows: 0x3711fc0 (btree pop_first removal,
node115-rsc-3711fc0), 0x3ddb0e0 (`Vec<(u64, EpochState)>::from_iter`, p06-epochstate-collect),
0x3932f00 (`BTreeMap<_, EpochState>` drop, node115-alt-decode3) and 0x3cef770
(`Option<(BridgeEpoch, EpochState)>` drop, node115-p06-stptr). The probe's own copies of those four
callees compile to bodies of different length (offline.log), so their destinations are accepted
because they are registered windows, not because the probe reproduces them.

## Source

[probe/src/l1_map.rs](probe/src/l1_map.rs) and the build command are those of
RE-009-node115-abci-history-pop-first, unchanged: `pop_first` pops the front row or the first tree
entry and then demotes a tree with fewer than 32 rows through a collect. [probe/src/main.rs](probe/src/main.rs)
adds the EpochState layout of RE-001-node115-p06-epochstate-collect (a 48-byte value whose drop is a
nested map) and one caller, `pe`.

## Observations and inferences

- [tools/xrefs.py](tools/xrefs.py): the only reference is a direct call at 0x36cb055, in an
  unregistered function that follows the staking functions `is_active_validator` (0x36c8430) and
  `signer_key` (0x36ca5b0).
- The key is a u64-sized stand-in for `BridgeEpoch` and the value a layout stand-in for the staking
  `EpochState`. Field names and declaration order are not established.
- Component foundation: the method belongs to `base/src/l1_map`, as in RE-009. It adds nothing to the
  first-party staking count.

## Replay

```sh
packet=research/work-items/RE-001-node115-p06-epochstate-pop-first
bash $packet/build.sh "$TMPDIR/pp"
python3 -B $packet/tools/packet.py $packet --rebuild --objects "$TMPDIR/pp/objects"
python3 -B $packet/tools/packet.py $packet --check
python3 $packet/tools/xrefs.py 0x3ceb2f0
```

`--check` needs only the target and bodies.bin. The tools are copies of
RE-001-node115-p06-error-iter-drop/tools, plus xrefs.py. New code is MIT.
