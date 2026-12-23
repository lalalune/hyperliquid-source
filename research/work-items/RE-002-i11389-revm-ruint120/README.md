# RE-002 #11389: revm-interpreter 41.0.0 host, control and CALL-family handlers and ruint `from_str` of node #115, rebuilt with ruint 1.20.0

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Attribution: dependency-tagged (component `evm` as in the wave-18 revm packet, dependency `vendored-crates:revm-interpreter`,
  and `vendored-crates:ruint` for `from_str`), not first-party credit. Unmodified crates.io sources.
- Result: 14 node115 windows, each a complete `.eh_frame` FDE and relocation-qualified: 11,784 bytes, 11,177 raw-equal,
  9 compiled bodies. The first version of this packet (commit 67a854f6ae) registered the three marked rows; the
  second version (commit 9d5a861167) added the revm features below and nine rows (8,407 bytes); the third version
  changes the database type of one harness context (below) and adds TSTORE and ruint `from_str` (791 bytes, 735
  raw-equal). The 12 earlier bodies are unchanged byte for byte.

| FDE start | bytes | raw-equal | handler |
| --- | ---: | ---: | --- |
| `0x432cd90` | 470 | 447 | `Interpreter<IW>::halt` (first version) |
| `0x4331150` | 1263 | 1243 | `instructions::host::sstore` |
| `0x43354c0` | 1058 | 987 | `instructions::control::return_inner` (first version) |
| `0x546bd10` | 1058 | 989 | same body (first version) |
| `0x4336fd0`, `0x4337680` | 836 each | 790 each | `instructions::contract::call::<STATICCALL>` |
| `0x4337320`, `0x4337d80` | 852 each | 806 each | `call::<DELEGATECALL>` |
| `0x43379d0`, `0x4338860` | 938 each | 892 each | `call::<CALLCODE>` |
| `0x43380e0`, `0x43384a0` | 946 each | 900 each | `call::<CALL>` |
| `0x4331640` | 150 | 146 | `instructions::host::tstore` (third version) |
| `0x29fe120` | 641 | 589 | ruint 1.20.0 `impl FromStr for Uint`, `from_str` (third version; owner table: proved `crate:ruint`) |

  The opcode of each call body follows from its checks: STATICCALL tests spec > 3 (BYZANTIUM), DELEGATECALL spec > 0
  (HOMESTEAD), CALL reads the static flag at +0x1a8 twice (static-call guard and `is_static`), CALLCODE once.

- Copies: each pair of node copies matches one compiled body. The harness compiles every handler twice (plain and
  inspector instruction tables) into byte-identical bodies that differ only in symbol hashes; `census.py` keeps one of
  them per window and picks hashes that agree across windows. In node #115 four relocation symbols resolve to a
  different address per copy: `call_helpers::load_acc_and_calc_gas` (GOT slots 0x64e6e00 and 0x64ea6f0), the drop glue of
  `Box<CallInputs>` and two anonymous constants. So the two copies of a call handler call different
  `load_acc_and_calc_gas` instances: one compiled body stands for both copies, as for differing-callee copies.
  Relocation values come from the compiler relocation records, not from node #115.

## Harness

`harness/` is the `RE-002-node115-revm-alloy-wave18-census` harness (revm 41.0.0, ThinLTO, rustc 1.95.0, jemalloc) with
these changes:

- `codegen-units = 2`. With 2 units `ExtBytecode::set_action` is inlined into every handler while the drop of
  `Box<CallInputs>` stays out of line, as in node #115.
- revm features `optional_block_gas_limit`, `optional_eip3607`, `optional_no_base_fee` (found in
  `RE-002-i11389-revm-optional-cfg`). They add three bools to `CfgEnv` and move the gas parameters to context +0x250, the
  offset node #115 uses.
- `ruint = "=1.20.0"` and a lockfile with ruint 1.20.0, bytes 1.11.1 and smallvec 1.13.2. ruint 1.20.0 is the only
  cached release that fits all 32 `z_vendor/ruint` panic locations of node #115
  (`RE-002-i11389-alloy-trie-retainer/ruint_fit.py`, output in `offline.log`). bytes 1.11.1 and smallvec 1.13.2 are the
  releases `RE-002-node115-data-objects/versions.tsv` names.
- Third version: the first context of `ex_revm_exec` takes `&mut CacheDB<EmptyDB>` instead of a `CacheDB<EmptyDB>` by
  value. TSTORE adds the offset of `JournalInner` inside the host to `rsi`; node #115 adds 0x270. The `&mut` context
  gives 0x270, the database by value 0x2e8 and the zero-size `EmptyDBTyped` context 0x290 (`census.py --journal`, output
  in `offline.log`). So the node host database is most likely pointer-sized (a reference, box or similar); its real type
  is not known. With this change the same TSTORE body becomes relocation-qualified, and the build also gives ruint
  `from_str`.

Controls in `offline.log`: the unchanged wave-18 lock at 2 units gives none of the target lengths for the first
three windows; the same harness without the three features (build of the first version) leaves SSTORE and all eight
call handlers unqualified (one immediate, the gas-parameter offset); this harness at 16 units matches none of the 12.

Control 3 in `offline.log`: the version-2 build (database by value) leaves TSTORE unqualified (145 raw-equal) and
matches the other 13.

## Reproduce

```sh
sh build.sh A; sh build.sh B
python3 -B census.py --generate A/x86_64-unknown-linux-gnu/release/deps B/x86_64-unknown-linux-gnu/release/deps
python3 -B census.py --rebuild B/x86_64-unknown-linux-gnu/release/deps
python3 -B census.py
python3 -m unittest tests.test_dep_revm_ruint120_115
```

## Observations, inferences, unknowns

- Observed: FDE extents, raw-equal counts, every byte outside the relocation fields equal, relocation targets consistent
  within each window, the controls.
- Inferred: node #115 builds revm with ruint 1.20.0 and the three optional features, and these handlers sit in a
  2-unit-like partition.
- Inferred: the database type of the node host that owns TSTORE is pointer-sized (journal offset 0x270); its type is unknown.
- Not closed: `load_acc_and_calc_gas` (0x4335cf0, 0x4336560, 0x546c330, 2,160 B each) is still a different length.
