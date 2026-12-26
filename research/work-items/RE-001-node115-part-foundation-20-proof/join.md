# RE-001 #3906 · Relative alternate debug name composition

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e558ef9e57044b574eaedf34351c5647cdc0fb97. Static linked ELF VAs.
The [split](README.md) identifies R13 as the name base and frame -0x48 as
its byte count. The [absolute-name study](../RE-001-node115-new23-child-foundation-033-proof/)
already binds both metadata calls and selected relative subpaths. The
additional question is how the relative name and parent slice reach
0x5c83dde, especially when a parent is absent versus present but empty.

## Observations and interpretation

The edges at 0x5c839d5 and 0x5c839df admit an empty name or a nonempty
name whose first byte differs from slash. Conditional on obtaining a
canonicalized buffer, 0x5c83b85 calls through 0x64e0938 to 0x5cab560.
The low-byte addition of 249 followed by an unsigned comparison with 3
admits exactly tags 7, 8 and 9. The helper at 0x5c83b9f then returns
a slice in RAX and RDX. The [independent path study](../RE-009-i3910-copy-file/)
supports interpreting the two helpers as next_back and as_path.

* Other tags take 0x5c83bfd, storing the signed-minimum sentinel from RBX
  to frame -0xa0. With nonzero original capacity the caller also releases
  that buffer via 0x5c83c16. Both branches reach 0x5c83dde **without**
  a build-ID lookup.
* A zero slice length takes 0x5c83c21, producing (0,1,0) and clearing AL.
  A nonzero length copies the parent through memcpy at 0x5c83bd7. The
  final byte comparison at 0x5c83bf2 sets AL only if slash is absent.
  At 0x5c83c73 this bit selects whether to reserve one byte and append
  0x2f at 0x5c83cac. Thus a nonempty parent with no trailing slash gets
  one even if the supplied name is empty. The repeated slash test at
  0x5c83c53 assumes unchanged name bytes since the initial branch.
* R15 is now the prefix length. If capacity minus R15 cannot hold the
  name, 0x5c83fba reserves space and reloads pointer and length. A zero
  name length skips copying. Otherwise 0x5c83ce5 calls memcpy with
  destination R14+R15, source R13 and count RBX. The length grows by
  exactly RBX. No separator NUL or ID suffix participates. At 0x5c83d09
  RSI and RDX carry the resulting slice and RDI addresses the metadata
  result at frame -0x3b0.
* For tag other than 2 and mode masked by 0xf000 equal to 0x8000,
  0x5c83d54 saves the length and 0x5c83d63 moves the capacity and pointer
  to frame -0xa0. The original allocation is released if needed. Tag 2
  and other file modes instead lead to 0x5c83dc4 and the build-ID lookup
  at 0x5c83dd9. The common join reads the first word at -0xa0 and skips
  the mapping call for the sentinel.

These are local walks with ordinary call returns and SysV register
preservation. Helper names and the regular-file interpretation are
inferences. There is no claim about filesystem results, unwind, whole
function equivalence or new byte credit. Next check the long-input
canonicalization helper against its short-input counterpart.

## Replay

The [log](join.log) includes raw instructions, five slot resolutions and
seven independent byte changes after validating the input. Each change
must fail the corresponding operand check. Tested on macOS arm64 with
Python 3.14.5 and Capstone 5.0.7. No captured instructions ran.

```sh
python3 -B research/work-items/RE-001-node115-part-foundation-20-proof/join.py
python3 -B -m unittest discover -s tests -p test_debug_join_115.py
```
