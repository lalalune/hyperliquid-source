# RE-001 #3925 · Can the two undecided vault functions identify their receivers?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis, offline x86 interpretation on synthetic heaps and independently built
MIT Rust. The captured binary and the built drivers are never executed.

**Both assignments remain weak under R7.** We can reproduce the two complete
functions with different Rust declarations, including an alternative for the
BOLE receiver that also reproduces the caller. This tests the inference behind
[the outstanding identity gate](../RE-001-node115-agy-vaults-identity-closure/).
The three create and three distribution handlers have a separate
[exchange decision](../RE-001-i3925-vaults-handler-owners/). No registry or gate change.

## Address helper at 0x46dba10

The [field audit](../RE-001-node115-vault-create-dec27/) found a nested
CreateVaultAction and an unread input fee tag. Does the argument order imply a
method on the action? [address.py](address.py) keeps the clone, fee omission,
opaque hash call and result logic of the [matched source](../RE-001-i3925-vaults-create-address-entry/).
Each build retains its own exported function pointer in the driver. The request
is called `CreateVault` in this harness. H160 is a local 20-byte stand-in.

| Declaration | Arguments after the result pointer | #115 comparison |
| --- | --- | --- |
| Free function | creator, request reference | Equal outside 13 relocation fields |
| Method on H160 taking self by value | creator, request reference | Same unlinked bytes and relocation descriptors |
| Associated function on CreateVault | creator, request reference | Same unlinked bytes and relocation descriptors |
| Method on CreateVault taking &self | request reference, creator | Same length, seven different bytes outside the fields |

All four have 399 bytes. In the last build, offsets 0x13–0x18 and 0x1e differ.
At 0x46dba21 the target saves RDX in RBP, spills RSI and loads the name length
from RDX+0x20. The negative control changes that binding while retaining the
algorithm. Offset 231 is the relocation to 0x38d2ef0 in the matching builds.
This excludes one declaration under the tested calling convention. It does
not settle where the original author placed the function.

## BOLE conversion at 0x3694920

The [static bound](../RE-001-node115-vault-bole-dec27/) leaves two possibilities
at the same address. [rebuild.py](rebuild.py) compares the
[existing map reference](../RE-001-i3925-vaults-holding-value/) with a
reference to an enclosing 56-byte record. Its first field is that 32-byte
map. The other 24 bytes are opaque. The substitution changes the return
type of the opaque user lookup and both callers of the conversion, and uses
the map field explicitly. There are no casts between the two types.

| Complete FDE | Size | Raw equal to #115 before placement | Equal outside relocation fields |
| --- | ---: | ---: | ---: |
| Conversion | 649 | 639 | 637 / 637 |
| Vault amount at 0x44a9430 | 895 | 791 | 787 / 787 |

The two builds agree byte for byte with each other in both functions. All
1,424 one-bit changes outside relocation fields are detected. The comparison
zeros exactly four bytes at each object relocation (3 and 27 fields). It
checks field offsets, kinds, addends and normalized symbol names between
builds. Compiler hashes and LLVM suffixes are removed by the original packet
helper. Anonymous section symbols in the BOLE log have an empty name.
These comparisons do not establish the contents of the pointed-to functions
or data, an independent link, a source file or a nominal type.

## Crossing from BOLE simulation to vault valuation

[trace.py](trace.py) reuses the [callback fixtures](../RE-001-i3925-vaults-bole-receiver/)
and the [amount interpreter](../RE-010-node115-vault-extra-term-vectors/).
It compares pointer values on two paths through the same synthetic store.

* With no supplied row, simulation 0x5491190 calls slot 0x64e6498 at 0x5491220.
  The 20-byte key at request+0x4c reaches 0x369a210. Supplying the address of
  a different, adjacent user's row at request+0x38 skips that lookup. Both
  paths form selected row+0x20 at 0x54912d9. This is address formation only.
* Without a requested amount, the selected pointer reaches RSI at the
  0x54913d8 call to 0x548f430, with the token in RDX and the reserve map on
  the stack. With amount 1, the selected reserve reaches RSI at 0x549175d.
  RDX names `l1/src/bole/user_state.rs` 239:44. The trace stops before those
  calls. The Location belongs to the simulation's call to 0x36a0040.
* For token zero, 0x44a9430 goes through the same lookup slot at 0x44a95da
  and passes the original keyed row to 0x3694920 at 0x44a9687, even after a
  simulation with a different supplied row. Both paths select the same reserve
  address. The conversion reads the index at reserve+0x78 and shares at
  leg+0x18. With 4,401 shares and index 10¹⁴−1 the credit is 4,400. The caller
  returns 7 + floor(4,400 / 100) = 51. Base value 7 and absence of other spot
  holdings come from the existing boundary models. The real division and
  user, reserve and leg lookups are interpreted.

Tokens 0 and 7, eight tree/wrapped-ring combinations, both row sources,
both amount modes and two tail byte patterns give 128 simulation prefixes
and 64 full vault amount calls. Setting all user tails to zero or 0xff
preserves the results. Four displacement changes break the observations.
The simulation's file reference cannot be transferred to the conversion.
The two pointer types still explain the same observations.

## Reproduction

From the repository root, with Rust 1.95.0, Python, Capstone and pyelftools.
The builds use locked offline release profiles with ThinLTO, checked
arithmetic and saved post-LTO objects. The address driver skips linking
because its allocator boundary is external. Only ignored temporary copies
of the source harnesses are changed. [offline.log](offline.log) contains
the comparison output, with trailing whitespace removed.

```sh
p=research/work-items/RE-001-i3925-vaults-receiver-alternatives
python3 -B "$p/trace.py"
python3 -B "$p/address.py"
python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
