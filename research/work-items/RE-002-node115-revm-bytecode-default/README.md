# OnceLock initializer of the revm-bytecode default bytecode in node #115

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

Three complete FDEs, 1,617 bytes, match outside their relocation fields. 1,457 bytes are raw-equal.

| Start | Bytes | Probe build |
|---|---:|---|
| 0x4350040 | 547 | two codegen units |
| 0x5b07eb0 | 535 | one codegen unit |
| 0x5be6db0 | 535 | one codegen unit |

Each is the std Once::call_once_force closure that runs the initializer of the static DEFAULT in
Bytecode::default_ref of revm-bytecode: an Arc of 0x80 bytes holding a legacy analyzed bytecode with one
STOP byte and a hash cell already set to KECCAK_EMPTY.

## Method and limits

The probe calls Bytecode::new_legacy and Bytecode::default. [census.py](census.py) uses the comparison and
relocation reader of RE-002-node115-std-env-process-probe. Extents are complete FDEs and lengths are equal.
Every byte outside the four-byte relocation fields is equal.

- Relocation fields are masked. Three of them are also checked in #115: two read the 32 bytes of
  KECCAK_EMPTY and one reads a single zero byte, the STOP code.
- The 547-byte form needs both callers in the probe and two codegen units. With only Bytecode::new_legacy
  every count gives 535 bytes.
- Scratch builds with other pins, summarized in offline.log and not replayed by build.sh, show the following.
  The bytes crate decides the form. bytes 1.9.0, 1.10.1, 1.11.0 and 1.11.1 give 535 bytes. bytes 1.12.1
  and 1.12.2 give 450 bytes, because the drop of the static code is removed. This narrows the bytes version
  behind these copies to 1.11.1 or earlier.
- revm-bytecode 10.0.0, 11.0.1, 41.0.0, 42.0.0 and 43.0.0 all give the same 535 bytes. The packet uses
  41.0.0, the version vendored under src/node115-db. The match does not fix the revm-bytecode version.
- The callers of these copies, and so the node code that asks for the default bytecode, are not named.
- No component gate changes. revm-bytecode is MIT. The probe and tools are MIT.

## Replay

Linux x86-64, Python 3.12, rustc 1.95.0. The build fetches the crates pinned in Cargo.lock. No captured code runs.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-revm-bytecode-default
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
python3 -m unittest tests/test_revm_bytecode_default_115.py -v
bash "$p/build.sh" work/a && bash "$p/build.sh" work/b
python3 "$p/census.py" --write work/a work/b
```

Results are in [offline.log](offline.log).
