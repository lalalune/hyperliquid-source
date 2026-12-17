# RE-015 node 115: incoming references to `global_constants`-private data and code (census, partial)

Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component: constants (issue 3909, identity gate). Static scan only; the node is never executed.
**No byte window is registered or credited by this packet.** It measures one input to the component
denominator (`total_function_windows`, still null) and does not set it.

## Question

Outside the `global_constants` CGU `0x1772f80..0x1778ad7`, which FDEs reference data or code that only
that crate emits? Those are the out-of-CGU candidates for the constants function set, or consumers.

## Method (census.py)

Ranges treated as constants-private (from the cgu-data-identity and reference-census packets):
.rodata CGU block `0x481928..0x482150`, .data.rel.ro CGU block `0x64111d8..0x6411450`, AwsName
(&str) table `0x6410ce8..0x64111d8`, the second AwsName table `0x63f8788` (79 x 16 B), the f64 table
`0x4671d0` (79 x 8 B), CGU code and the CGU export GOT slots `0x64e23e0..0x64e2418`.
A numpy prefilter takes every 4-byte position in .text whose rel32 reading lands in a range; each FDE
holding a hit is then disassembled with capstone, and only RIP-relative memory operands and direct
call/jump targets that land in a range are kept. FDE extents come from tools/fde_extents.py.

## Observed (offline.log, census.json)

- 135,313 .text FDEs; 1,161 hold a prefilter hit; **155 FDEs (437,973 B) outside the CGU** have a confirmed reference.
- **141 FDEs (416,768 B) reference only** the Once closure vtable `0x6411220` and the Location `0x6411248`,
  i.e. an inlined LazyLock force of STATIC_CONFIG. Registry snapshot at this commit: 127 unregistered,
  7 storage, 2 constants, 2 evm-rpc, 2 foundation, 1 action-wire.
- **14 FDEs** reference something else (census.json, summary.registry_snapshot_other):
  - aws_table2 `0x63f8788`: `0x14bf120`, `0x14c07c0`, `0x14c12b0` (serde/rmp AwsName codecs, registered constants).
  - f64_table `0x4671d0`: only `0x15474d0` (scheduled factor, registered constants). No other FDE reads the table.
  - CGU .rodata literals: `0x1778c60` (Chain::fmt, registered constants), `0x46ddb50` and `0x57d1bb0`
    (`0x482104`, registered constants), and five 25-B expecting thunks registered as foundation
    (`0x14c2a00`, `0x14c2a20`, `0x26a1ab0`, `0x46ddf10`, `0x57d1930`; literals `0x48210e`, `0x481f78`).
  - Unregistered: `0x2e11b00` (8,506 B; aws_name.rs:213:29 Location `0x6411208` and the not-implemented
    literal `0x481f69`, the validator-pair monitor) and `0x5a6dd30` (1,200 B; loads AwsName::fmt `0x1774e60`
    from GOT `0x64e2408` as a Display pointer).
- The CGU itself reaches its export slots through the GOT (for example call [0x64e23e8] at `0x1772faf`),
  so a GOT call does not by itself show a crate boundary.

## Inferred

- The force-only FDEs are STATIC_CONFIG consumers in other components, not constants functions; they do not
  enter the constants denominator. `0x2e11b00` and `0x5a6dd30` are consumers too (they inline the
  aws_name.rs:213 guard or format an AwsName), owned by their callers components.
- The 25-B expecting thunks reference CGU literals because the linker merges equal string constants; a shared
  literal is not an ownership signal, so their foundation attribution is not contested here.
- Every out-of-CGU FDE found by this method whose body is constants code is already registered. This census adds
  no new constants function to the known set; it bounds it from the data side.

## Unknown / limits

- Constants code inlined or monomorphised elsewhere **without** touching these ranges (for example AwsName
  visitors such as `0x14be630`, which uses neither table) is invisible to this method. The census is a lower
  bound on reference-carrying functions, not the denominator.
- Data reached only through registers loaded from other data (double indirection) is not followed.
- The registry snapshot in census.json is dated to this commit; the scan part is binary-derived and stable.

## Relation to earlier packets

- RE-001-node115-constants-scope-census already found that the only code references to `0x63f8788` and `0x4671d0`
  come from constants windows, and that `0x2e11b00` carries only an inlined assert. This census reproduces both
  results with an independent whole-`.text` scan; they are not new findings.
- RE-015-i3909-data-init-unwind-closure counted FDEs that reference `STATIC_CONFIG` through GOT `0x64e0918` (188)
  and the single f64-table reader. This census uses a different anchor (the force vtable and Location) and is not
  comparable one-to-one with that count.
- New here: the 141 force-only consumers with a registry snapshot, the consumer `0x5a6dd30`, and the observation
  that the CGU itself calls its export slots through the GOT.

## Reproduce

    python3 research/work-items/RE-015-node115-constants-incoming-reference-census/census.py
    python3 -m unittest tests.test_constants_incoming_reference_census_115 -v
    (cd research/work-items/RE-015-node115-constants-incoming-reference-census && sha256sum -c MANIFEST.sha256)

The census takes about one minute.
