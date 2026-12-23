# RE-010 #3925 · Read reverse ownership through the wrapped bucket

Component vaults. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `26150a2f5f0a2a6c2cae7945dcd07822ca1c2adc`. MIT. Static only.

## Reproduce

Repository root, Python 3.12.3, GNU objdump 2.42. No node execution.

```sh
set -eo pipefail
p=research/work-items/RE-001-i3925-subaccount-create-ownership
for d in reverse-insert reverse-readback; do (cd "$p/$d" && sha256sum -c MANIFEST.sha256); done
python3 -B "$p/reverse-readback/readback.py" | cmp - "$p/reverse-readback/offline.log"
bash "$p/reverse-readback/dump.sh" | cmp - "$p/reverse-readback/raw.txt"
```

## Evidence and comparison

The older RE-001-node115-vaults-behavior-subaccount vectors model the
index search. The sibling insertion packet stops at the creation branch.
Here both readers reuse its actual interpreted heap without repacking.
The sole call hook supplies the same synthetic colliding hash at 0x4717440.
The three reader FDE extents and hashes are in offline.log. raw.txt gives
complete Intel disassembly at ELF VAs without symbolic annotations.

Membership and master lookup pass tracker+72 at 0x366b0b2 and 0x366afd8
to 0x3ed25b0. For each fingerprint match the helper reads an index
backwards from the control base, checks it at 0x3ed2623 and compares
20 child bytes at row+8 with stride 48. A hit returns 1 and the index.
Membership checks the tag. Master lookup checks the index again and
copies row+28 and row+44 to output+1 and +17. A miss writes only tag
zero in the checked output. The reader pair sees the new owner even
at the forced pre-assertion snapshot. This says nothing about persistence
of a failed transaction.

## Results and limits

69/69 paired queries pass, including the following groups.

* One replacement and 20 append states each queried for new, prior and
  absent keys in the append cases (61 pairs total). Both readers visit
  indices 0,1,2 to retrieve the wrapped row and 0,1 for the prior row.
* Four perturbations isolate the mirror, primary control, invalid index
  and stored hash. With home slot 30 the load at 0x3ed25ec consults
  control+32 for slot zero. Clearing that mirror alone hides the child.
  Clearing the primary alone or zeroing the row hash leaves it visible.
  Index 3 at length 3 reaches 0x3ed26bf in both readers with Location
  0x647a850. Interpretation stops before the indirect panic call.
* Four synthetic extended-table cases put index two in the second
  group at slot 14. Hit and miss both compare 17 candidates. Replacing
  lane two of the first group with 0x80 still permits the second group.
  With 0xff the remaining first-group candidates are checked before
  the miss exits at 0x3ed267a. These corruptions isolate dependencies.

Both queries preserve the checked tracker, rows, controls and input.
Six instruction mutations fail their designated comparisons. No new
compiled window, masks, Rust build, registration or gate. Actual hashing,
growth, rehash and authorization remain open. Next trace growth from
0x3eceb96 and test whether the relocated control array preserves both
reader results across the capacity boundary.
