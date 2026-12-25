# RE-001 / #3906: foundation, wave 19: the third Bridge2 drop, 0x3d09390 (970 B)

`0x3d09390..0x3d0975a` of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) is
`core::ptr::drop_in_place::<Bridge2>`, the copy in which the drop of the deposit vote tracker is inline. The rebuilt function
has the size of the whole FDE and equals it in all bytes outside its operands: 970 bytes, 859 raw-equal.

RE-001-i3925-p01-bridge2-drop-v3 had this function at 967 bytes from the same source and named the residual: the rebuild kept
the capacity and pointer of the deposit ring in registers across the two slice drops, the node loads both again.

## What was missing

Only the number of codegen units of the crate that holds the drops: 5 in place of 64. The register reuse is decided by which
container drops share a unit with the `Bridge2` drop before ThinLTO. Of 1 to 6, 8, 10, 12, 16, 32, 64 and 128 units only 5 gives this code; 6 and more all give the 967-byte form.

## What is checked

- `verify.py --rebuild` copies the harness of RE-001-node115-state-type-drop-glue, applies the edits listed with their reasons
  in `plan.json` (four removed lines are those of the earlier packet), and builds it twice with Cargo 1.95.0, offline, with an
  empty `CARGO_HOME`. The lock file has no registry entry. Nothing is linked into an executable or run.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.
- Four operands are not proven, two callees at two places each: the vote tracker drops `0x3cfc440` (216 bytes here, 321 in
  the node) and `0x3cfa790` (224, 333). All other calls lead to functions equal to the compiled callee outside operands.

The type names and field layout come from the earlier packets and are inferences. The unit count is a build device, not a
claim about the node.

## Registry

This packet registers nothing. The range is held by the extent-mismatch row `node115-i3925-p01-3d09390` in
`research/byte-windows/vaults-p01.json`, a shard of another worker. `proposed-window.json` is the row that can replace it.
Adding it without removing the old one would create an overlap. No component gate changes. `offline.log` is the output of
`python3 -B verify.py --rebuild --self-test`, which takes about three minutes.
