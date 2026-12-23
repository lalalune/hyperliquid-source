# RE-001 #17906 · ModifyAction and the unmatched WireQty caller

Action-wire and assets, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference d03806231dfcd9500f3d0e43fa65709d7965b9dc.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7 (x86-64 detail)
and pyelftools 0.33. Static read only. Uses sibling i17906-writer-growth
for ELF and digest handling. No build or execution of the node.

```bash
p=research/work-items/RE-001-node115-wire-qty-normal-form/i17906-modify-order
python3 -B "$p/compare.py" >work/compare17906
diff -u "$p/results.txt" work/compare17906
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Previously the twentieth paired WireQty caller had only a cleanup
classification. In original ELF VAs the 660-byte ModifyAction serializer
at 0x291df40 reads "order" at 0x5fec68 and calls 0x2893980 from
0x291e02e. The Rust PLT32 field +239 names Order::serialize. The other
parent at 0x3c26000 reads the same key and calls 0x3be3290. This explains
the different destination in catalogue node115-dcopy-3c26000. Only
the first parent is compared here to the archived Rust body.

## Implementation and comparison

RE-010-alt-action-serializers supplies the Rust object bytes and relocation
records for src/node115-alt-trading-action-serialize. See results.txt for
input hashes, complete FDE addresses and sizes, raw target, changed
instructions, branch indices and external references. The parent matches
576/660 raw and 576/576 outside relocation fields. The sibling Order at
0x3be3290 matches 627/715 raw and 615/615 fixed. Masks cover only the
listed four-byte fields with addend -4. No new compilation claimed.

The 761-byte Order candidate at 0x2893980 has 173 instructions versus
171. The comparison follows all 20 local branches by instruction index.
Stack displacements below 16 move by +8, those from 16 through 103 by
+48 and higher slots by -96. Passing rsp becomes passing rsp+8 except
at end. The je at 0x2893bd7 skips the optional field and lands on the
extra 16-byte copy from rsp+8 to rsp+32, which becomes the end argument.
This is consistent with the optional c in types.rs. The two converted
strings move to rsp+64 and rsp+88 and feed p and s through 0x25a0750.

## Results and limitations

All 25 references correspond by instruction form. The five key bytes,
decimal destinations, GOT slots and resume calls agree. Distinct direct
helpers and panic data are logged without assuming equivalent referents.
Five single-byte controls reject changes to a stack slot, decimal call,
key, copy and branch. This is a structural comparison only. Unequal
extents preclude aligned Rust credit for 0x2893980..0x2893c79. No
registration or gate requested. Next resolve the two field writers at
0x293ad50 and 0x293bc40, especially the 55 versus 201 byte t helpers.

The Linux rerun `python3 -B -m unittest discover -s tests -p '*wire*qty*.py' -v`
passed all 31 cases including the historic shift counterfactual (tests.txt).
This does not establish hosted shard status.
