# RE-010 #3925 | The two JSON readers of VoteGlobalVaultModification, 0x39a25e0 and 0x3ffa080

- Target: Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. No captured code was run. No gate changes.

[RE-005-i3912-buffered-vault-modification](../RE-005-i3912-buffered-vault-modification/README.md) solved the reader for the
rmp_serde error at 0x3a6f630 by giving the field `n` another string type than `d`. Do the two serde_json readers follow
from the same model?

## Result

Yes. **2 functions, 13,977 bytes are equal outside relocation fields** (12,908 bytes raw-equal).

| extent | bytes | fields | caller | what it is | credited to |
| --- | ---: | ---: | --- | --- | --- |
| 0x39a25e0..0x39a410c | 6,956 | 147 | 0x3b290b0 | `ContentDeserializer<serde_json::Error>::deserialize_struct`, for votes below a `type` tag | vendored-crates, like 0x3a6f630 |
| 0x3ffa080..0x3ffbbed | 7,021 | 145 | 0x4730610 | `<&mut serde_json::Deserializer<StrRead>>::deserialize_struct`, for votes read directly | action-wire |

[census.json](census.json) has the windows, fields and operand counts, [bodies.bin](bodies.bin) the compiled bodies,
[offline.log](offline.log) the output of the commands below. The two readers come from two different programs.

## What made them match

* 0x39a25e0 needs both type changes. With `n: Option<DecimalString>` it is 6,954 bytes, with `Option<u64>` counts
  7,103 bytes. With `n: Option<UnvalidatedString>` and `c`, `l`: `Option<Unvalidated<u64>>` it is equal. That the counts
  are wrapped once more also explains why the sibling packet found its `Option<u64>` reader with another inlining. The
  recipe and its import limit are those of that packet; with the default limit the body is 6,954 bytes.
* 0x3ffa080 does not depend on these types: all of them give the same body. It needs `drop_in_place::<io::Error>` to stay a function of its own,
  which [drop_band.rs](drop_band.rs) causes with two more users. Without it the body is 6,926 bytes.

## Observed, inferred, unknown

* Observed: equal length and bytes outside the fields over whole unwind-table extents, from two clean builds with the same
  result. Operand checks: called functions are unwind-table starts, and constants, strings and jump tables agree. Both refer
  to `struct VoteGlobalVaultModification` and to the keys v, n, d, c, l, a, w, p, s.
* **Callees that differ** (`--callees`). 0x39a25e0: 20 of 21 compiled callees are equal. The 21st is the reader of
  `n`. #115 calls 0x398a070 (257 bytes) for both `n` and `d`; the harness has the same function for `d`, but for `n` one of
  481 bytes, with the newtype reader inlined. 0x3ffa080: 19 of 22 are equal; 0x3ef1a90 (102 bytes, 207 compiled),
  0x4517db0 (335, 354) and 0x5c56b60 (619, 1,069) differ in inlining. All four are registered from other builds. No
  credit is taken for callees.
* Inferred: the wrapper types. The name `UnvalidatedString` is from the model, and what the counts count is unknown.
* The import limit and drop_band.rs are build devices, not claims about the node.
* Not checked: exception tables, final placement and call destinations by identity.

## Reproduce

Linux x86-64, rustc and cargo 1.95.0, Python 3.12 with pyelftools, from the repository root. Dependencies are vendored.

```sh
p=research/work-items/RE-010-i3925-vault-modification-readers
bash $p/build.sh buffered work/m/b1; bash $p/build.sh direct work/m/d1
python3 -B $p/census.py --verify --rebuild work/m/b1/obj,work/m/d1/obj
python3 -B $p/census.py --callees work/m/b1/obj,work/m/d1/obj
bash $p/build.sh buffered work/m/bo DecimalString; bash $p/build.sh direct work/m/do DecimalString
bash $p/build.sh buffered work/m/bu UnvalidatedString u64; bash $p/build.sh direct work/m/du UnvalidatedString u64
bash $p/build.sh direct work/m/dn UnvalidatedString 'Unvalidated<u64>' no
for d in b1 d1 bo do bu du dn; do python3 -B $p/census.py --near work/m/$d/obj; done
python3 -B tools/run_tests.py --only tests/test_vaults_i3925_vault_modification_readers_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

`--near` lists every compiled reader of the record. The rmp_serde reader (8,273 bytes) is `not equal` there because this
packet does not store it.
