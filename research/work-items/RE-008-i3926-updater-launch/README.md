# Consensus task launch on node #115

RE-008, #3926. The full Linux x86-64 function at `0x5a7e360..0x5a7e539`
launches `node_ip_updater`. The input is the pinned node
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
read as data.

[Earlier static work](../RE-001-i3906-b-node-ip-launch/README.md) located
the task and left the tree branch open. [launch.rs](launch.rs) models the
input with two Arc fields at +176 and +192, a home address at +352 and
a BTreeSet at +16. The check at +32 reads its length. Cloning a nonempty
set reaches the compiler's BTreeMap clone_subtree helper. On unwind the
second Arc is released before the first. The captured future occupies
320 bytes with alignment 8. Its node vtable points to the separately
studied [drop](../RE-001-node115-foundation-ip-drop/README.md) and
[poll](../RE-008-node115-c3926-peer-supervisor/README.md) functions.

## Comparison

The compiler emits a 473-byte function. Of those bytes 399 match raw,
including all 381 outside 23 four-byte relocation fields. Binding those
fields to the observed addresses in [verify.py](verify.py) gives 473/473.
The unwind record agrees including all nine call-site entries. The
registry preserves the original object bytes and compiler fields.

The build copies the existing MIT peer supervisor source into a temporary
directory, returns its async block before boxing and boxes it at launch.
One node codegen unit keeps both Arc pointers live through exceptional
cleanup. Binding the home address before cloning the set matters. Moving
that copy to just after the clone leaves the same length and relocation
fields but changes 66 bytes in this build. The extra synthetic tasks in
`retain` keep the handoff and trait-object cleanup shared.

The inputs to placement include observed addresses for helpers, slots,
constants, the initializer and panic locations. The handoff and initializer
are stand-ins. The source types and field names are inferred. This result
covers one launcher. It does not establish the original source spelling,
independent link order, identical callee bodies in this build, network
behavior or a component gate.

## Reproduce

From the repository root with Rust 1.95.0 and the Linux x86-64 target installed

```sh
p=research/work-items/RE-008-i3926-updater-launch
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest discover -s tests -p test_consensus_updater_launch_115.py
```

The rebuild uses two empty Cargo homes, locked vendored inputs, ThinLTO
and a no-op final linker. Neither the probe nor the node runs.
