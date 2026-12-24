RE-008 (staking, issue 3920 lane): second TokenDelegate handler at 0x55f4020
============================================================================

Linux x86-64 node 115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: `staking`. One window, 893 bytes, newly registered.

Result
------

`delegate.rs` compiled with rustc 1.95.0 gives a 893-byte function
(`token_delegate_event`) for the complete FDE `0x55f4020..0x55f439d`.
867 bytes are equal raw. 0 bytes differ outside the 8 relocation fields.
Every field is bound to its #115 destination, and each GOT slot to its
`R_X86_64_RELATIVE` pointee (`offline.log`):

| Field | Destination | Meaning |
| --- | --- | --- |
| PLT32 | 0x5630000 | drop of the shared error (copy of 0x42320d0) |
| GOTPCREL 0x64e7e70 | 0x3c34fd0 | staking ledger update (change_delegation) |
| GOTPCREL 0x64ebc48 | 0x51fc5d0 | event recorder, not yet identified |
| GOTPCREL 0x64e7e78 | 0x3c3a0b0 | validator registration time |
| GOTPCREL 0x64e7e80 | 0x46f40b0 | exempt set of the chain |
| PLT32 | 0x51d19b0 | BTreeMap get (alloc) |
| PC32 | 0x459058 | f64 31557600.0 (365.25 days), 8 bytes equal |
| GOTPCREL 0x64e7e88 | 0x3d66200 | deadline |

Two builds are identical. Two controls differ: leaving LLVM branch folding
on (891 B), and writing the flag as `kind != 0` (891 B).

Observations
------------

* Direct callers: 0x532f900, 0x5513c74, 0x561044f (E8 census in `verify.py`).
* The body is the handler of RE-008-staking-token-delegate (0x2c68bb0, 720 B)
  with other Exchange offsets: native tag +0x80, token word +0x88, events
  +0x7c0, chain +0x170a, staking state +0x18f8, configured minimum +0x1c00.
  It has one extra step: after the ledger returns Ok (niche tag 0x1a2), an
  80-byte event {amount, token, &exchange, &exchange+0x90, user, validator,
  chain, undelegate} is passed by value to the recorder at slot 0x64ebc48.
* Errors: missing native token 0x10a, zero amount 0x33, ledger and
  registration errors are propagated.

Inferences and stand-ins
------------------------

* The Exchange, Request, Mode and Error types are the stand-ins of the earlier
  packet, extended with the fields read here. Names are inferred.
* `lookup` is a private `inline(never)` wrapper around `BTreeMap::get`. Its
  call field binds to the target's direct call to the alloc instance 0x51d19b0.
  The wrapper body itself is not compared.
* The event's field declaration order follows the store order in #115. With
  two reference fields and a bool, rustc's layout puts the fields at the
  observed offsets (amount 0, token 8, exchange 0x10, f90 0x18, user 0x20,
  validator 0x34, chain 0x48, undelegate 0x49).
* `let undelegate = (kind != 0) as u8 != 0;` is the form that keeps the flag
  in a register from before the switch, as #115 does (`test bpl,bpl; setne
  bpl; je`). The plain comparison is the second control. This line reproduces
  the codegen. It is not a claim about how the original was written.
* `-Cllvm-args=-disable-branch-fold` is the setting the sibling packet
  RE-008-staking-token-delegate uses for 0x2c68bb0. It is an LLVM option
  chosen to reproduce the code, not a recovered build setting.

Unknowns
--------

The recorder 0x51fc5d0 and the meaning of the Exchange field at +0x90 have
not been identified. The original linked build configuration is not known.

Reproduce
---------

```sh
p=research/work-items/RE-008-node115-token-delegate-record
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"          # rebuild, compare, bind relocations, controls
python3 -B "$p/verify.py" --check  # committed body only
```

Needs rustc 1.95.0 (sysroot only), Python 3 and pyelftools. The node is read, never executed.
