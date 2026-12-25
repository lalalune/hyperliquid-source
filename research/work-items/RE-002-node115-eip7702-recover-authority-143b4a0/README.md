# RE-002 #11389 · Rebuild SignedAuthorization::recover_authority at 0x143b4a0

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only: nothing is signed, recovered or run.
Which published releases compile to the 3,290-byte function at 0x143b4a0?

## Observations

- FDE [0x143b4a0, 0x143c17a). Its only reference is the GOT slot 0x64dfa88, called at 0x5be3b63 from [0x5be3b50, 0x5be3c1e),
  the registered revm-context-interface `AuthorizationTr::authority`.
- The function names itself: the panic location at 0x63f52a0 is `z_vendor/alloy-eip7702/src/auth_list.rs` 155:23, and two locations
  are `z_vendor/secp256k1/src/context.rs` 48:18 and 51:39.
- It checks the parity byte, compares `s` with half the curve order, writes the magic byte 5 and the RLP list (chain id, address,
  nonce), hashes it (0x143d110), parses the compact signature, recovers the key and hashes the 64-byte public key.

## Result

`cargo +1.95.0 build` of an own `main` that only takes addresses ([harness](harness/)), O3, ThinLTO, overflow checks:

| FDE | Bytes | Raw equal | Equal outside 41 fields | Unwind record |
| --- | ---: | ---: | ---: | --- |
| 0x143b4a0 | 3,290 | 3,157 | 3,126/3,126 | equal |

[rebuild.py](rebuild.py) ties every relocation field to what the object names there: imports by name, functions by their own body from
the same build or by a registered window, constants by bytes, panic locations by file, line and column. All 41 fields are tied; three
of them are the slot of `context_no_precomp`, compared as a data slot only. [offline.log](offline.log) lists each field.

Releases: alloy-eip7702 0.6.3, alloy-primitives 1.7.3 (1.6.1 gives the same bytes), secp256k1 0.31.1, bytes 1.11.1, keccak-asm 0.1.6 and
**ruint 1.20.0**. Controls that change one release each fail:

| Changed | Bytes | Instructions (target 605) |
| --- | ---: | ---: |
| ruint 1.21.1 | 3,289 | 605, different order in `leading_zeros` |
| ruint 1.18.0 | 3,681 | 681 |
| keccak-asm 0.1.9 | 2,836 | 558 |
| bytes 1.12.2 | 3,157 | 570 |

ruint 1.19.0, 1.20.0 and 1.20.1 all give the matching body. The panic locations of #115 choose between them: [ruint.py](ruint.py) reads
the 32 distinct `z_vendor/ruint` positions of the target and looks at the text there in each release. In 1.20.0
all 32 are the start of an expression that can panic ([ruint.log](ruint.log) prints them; the simple pattern accepts 30, against 20 or
fewer in any other release). [versions.tsv](../RE-002-node115-data-objects/versions.tsv) had no release for ruint because
1.20.0 was not among the compared sources. Harnesses that pin ruint 1.18.0 or 1.21.1 can therefore miss for this reason alone.

## Controls

A start moved by one byte, a truncated body, a flipped opcode bit and each of the 41 omitted fields are rejected. A destination moved
by 16 bytes (8 for a GOT slot) changes the tie of every field for which the log reports it.

## Gaps

Release choice is by agreement of code and locations, not proof of the original lock file. The `context_no_precomp` static and the GOT
slot placement are observed, not predicted. Whole-ELF identity stays open.

## Reproduce

Rust 1.95.0, Python 3.12, pyelftools, capstone, the locked crates in the Cargo cache.

```sh
p=research/work-items/RE-002-node115-eip7702-recover-authority-143b4a0
for i in a b; do bash "$p/build.sh" work/r$i; done
bash "$p/build.sh" work/rc1 ruint 1.21.1      # also: ruint 1.18.0, keccak-asm 0.1.9, bytes 1.12.2; each fails in rebuild.py
python3 -B "$p/rebuild.py" "$p" work/r{a,b} | cmp - "$p/offline.log"
python3 -B "$p/ruint.py" ~/.cargo/registry/src/*/ruint-1.{17.2,18.0,19.0,20.0,20.1,21.0,21.1} | cmp - "$p/ruint.log"
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```
