RE-010 · Router-2 spec clone handler 0x58c39e0 (234 B)
======================================================

Component `action-dispatch` (#3924). Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are linked VAs. Static analysis only; no captured program ran.

Result: the complete FDE 0x58c39e0..0x58c3aca (234 B) **matches** one
rustc 1.95.0 rebuild once its four relocation fields are placed:

| Field | Native destination | Checked |
| --- | --- | --- |
| direct call `clone_subtree` | 0x523bda0 (FDE 0x523bda0..0x523c17d) | not compared |
| GOT call `ext::put` | slot 0x64e6dd0, RELATIVE to 0x44d7f10 | not compared |
| `lea` of the panic `Location` | 0x64a3eb8 | file, line 306, column 46 |
| GOT call `core::option::unwrap_failed` | slot 0x64df830, RELATIVE to 0x1680c10 | not compared |

One new window (234 B) is registered; no callee earns credit.

Observations (target)
---------------------

* The second timed router 0x55faa80 calls it directly at 0x55fb854 (the
  verifier checks that call). The 54-byte call-free prefix occurs three times in the
  image (`records.json`, `call_free_prefix_hits_in_image`).
* Payload words +0, +8, +0x10 are root pointer, height and length of a
  `BTreeMap`. Length zero writes an empty map to the stack; otherwise a
  null root panics through `unwrap_failed` with the `Location` above, and
  a non-null root is cloned by 0x523bda0. Payload +0x18 follows the map
  in a 32-byte stack value; the GOT callee gets exchange + 0x1710, a
  pointer to that value, the unchanged third argument and exchange +
  0x4a78. A 0x1a2 word gives result byte 0xe; otherwise the 0x70-byte
  error goes to result +0x10 under byte 0xf.
* The native `Location` names
  `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/map.rs`
  line 306, column 46: the `unwrap` in `BTreeMap::clone` of the same
  rustc 1.95.0 commit. The rebuilt `Location` has the same line and
  column (its file path is the local toolchain path and is not compared).

Inferences
----------

* Source shape: `put(&mut ex.a, Spec { map: a.map.clone(), x: a.x },
  user, &mut ex.b)?; Ok(Success::Unit)` with `put` in another crate
  (`ext.rs`, built as an rlib) and the `Result<Success, ActionError>`
  model of RE-010-node115-signer-and-transfer-handlers. In scratch the
  `match`/`return Err(e)` and `.map(|()| Success::Unit)` forms gave the
  same instructions (not replayed here).
* The map key and value types (`u64` stand-ins), the names and the
  meaning of the two exchange fields are unknown; the clone subtree
  callee differs with them but is not compared.

Method
------

`verify.py` builds `ext.rs` as an rlib and `main.rs` against it twice with
`-Copt-level=3 -Coverflow-checks=yes --edition 2021 -Ccodegen-units=16
-Clto=thin`, requires exactly the four relocations above (by symbol,
kind and opcode), reads the two GOT slots from the native displacements
and requires RELATIVE entries for them, checks the native and rebuilt
`Location`, places all four fields and compares all 234 bytes. Unplaced,
221 bytes agree. 1,872 single-bit flips fail. `offline.log` records the
commands and outputs.

Unknowns: callee bodies, names, unwind/CFI bytes, the router arm number and
whole-module identity. No gate change.

Replaying the archived record
-----------------------------

On base `5314014a39`, the #3924 check
`python3 -B -m unittest discover -s tests -p test_action_dispatch_spec_clone_115.py -v`
failed with `records.json is stale`. Only the shared ThinLTO suffix of
`clone_subtree` at offset 55 and the anonymous `Location` at offset 224
changed, from `.llvm.4138933723571919644` to `.llvm.428659519179127049`.
Both fresh builds produced the same full names and the same 234 placed
bytes. Each symbol resolved uniquely in the same object,
`sc.sc.628346dcc2cbbfe7-cgu.1.rcgu.o`.

The verifier checks those definitions using their full names and compares
both fresh relocation lists exactly. For comparison with the archive only,
it removes the final numeric suffix from those two names after checking the
numbers agree within each build. All remaining symbol text, relocation
fields and record values must match. The test pins the original record
digest and checks that divergent suffixes or changed fields fail.
