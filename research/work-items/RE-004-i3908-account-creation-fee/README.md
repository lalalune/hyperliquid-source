# RE-004 #3908: fee for a recipient without an account (0x2bfad60)

Component `assets`, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Bounded question: can the complete FDE `0x2bfad60..0x2bfb071` be rebuilt from independent Rust? No gate changes.

## Result

One first-party FDE, 785 B, with no difference outside relocation fields (721 B raw-equal). All 16 relocation fields
refer to the expected destination.

## Observed

- Arguments: the state and two addresses. The result is a `u64` and a flag.
- The result is (0, false) if `0x4200d90` accepts the second address for one of the kinds 1, 2 or 3.
- `0x2a8a770` returns a row for the first address. If the row's byte at `+0x3e` is zero:
  - The result is (0, false) if the second address is in the map at `+0x60` of any row of the state's vector at `+0x7c0`
    (rows of 0x510 bytes), in the map at `+0x3f0`, equal to twenty bytes 0x22 (`0x7c87ef`), or accepted for kind 0.
  - The result is (0, true) if the first address is the optional address at `+0x12c` of token 0
    (`l1/src/spot_meta.rs:119:33`).
- Otherwise the result is (0, false) if the first address is accepted for kind 1, 2 or 3, and (1,000,000, false) if not.
- A map with one entry compares the key directly, without a hash.

## Source shape

- The check of the kinds 1 to 3 is a function in another codegen unit that is inlined at link time. This decides how
  the zero results are merged.
- The map lookup is generic and not `#[inline]`. This decides the order of the cases for one entry and none.
- The constant address is a `static` in another codegen unit, so its comparison is not folded.

## Inferred or unknown

Names are inferences, including "fee", "creation" and "deployer". The meaning of the byte at `+0x3e` is unknown. The
callers `0x2bfb080` and `0x2bfd360` are not rebuilt yet. The called functions are boundaries: the hash, the two table
probes, the row lookup and the address check. The harness's stand-ins for them only serve the tests. The table probe scans
the entries, and the address check knows a single form per kind.

## Reproduce

From the repository root, with rustc 1.95.0 and Python 3:

```sh
bash research/work-items/RE-004-i3908-account-creation-fee/replay.sh   # two clean builds and unit tests
python3 research/work-items/RE-004-i3908-account-creation-fee/census.py --verify
python3 -m unittest tests.test_assets_i3908_account_creation_fee_115
```

[offline.log](offline.log) is the replay output. The harness has no dependencies and no lockfile. The test flips
one bit outside and inside the relocation fields as negative controls. The captured node was only read, never
executed. MIT.
