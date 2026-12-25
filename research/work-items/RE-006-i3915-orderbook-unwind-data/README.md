# RE-006 #3915 · Unwind data windows of order book functions

- **Component**: orderbook. Issue: #3915.
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: rustc 1.95.0 (59807616e 2026-04-14), LLVM 22.1.2, crates from the repository and the local cargo cache; nothing is downloaded
- **Claim status**: observation. Every registered record is what rustc emitted for a function whose code equals a registered window outside
  relocation fields. Link fields are computed from addresses, and every registered byte equals the node.
- **Static only**: the node is parsed, never executed. No gate is requested.

## Result

| Section | Records | Windows | Bytes | Filled link-field bytes |
| --- | ---: | ---: | ---: | ---: |
| `.eh_frame` | 176 | 103 | 13,464 | 1,852 |
| `.gcc_except_table` | 111 | 60 | 8,004 | 0 |
| `.eh_frame_hdr` | 176 | 106 | 1,408 | 1,408 (all computed) |

22,876 bytes in all, from 70 builds ([builds.tsv](builds.tsv)); the largest:

| Build | FDEs registered here |
| --- | ---: |
| `research/work-items/RE-006-i3915-book-user-state-encoders/harness` | 18 |
| `research/work-items/RE-001-node115-residual-retrace-readers (README commands)` | 6 |
| `research/work-items/RE-006-i3915-twap-due-drain (README commands)` | 6 |
| `research/work-items/RE-006-i3915-twap-user-cancel (README commands)` | 6 |
| `research/work-items/RE-006-node115-book-json-readers (README commands)` | 6 |
| `research/work-items/RE-001-node115-foundation-json-trigger-enum (README commands)` | 4 |
| `research/work-items/RE-001-node115-residual-book-return (README commands)` | 4 |
| `research/work-items/RE-002-node115-part-vendored-crates-14-retrace-json (README commands)` | 4 |

Of the order book function list, 201 functions still have no registered frame record, 152 of them also lack their exception table. 76 of
the 201 have an equal body, the others have none, so no build can give their record yet.

**Filled bytes are not compiled content.** The windows have `relocations: null`, so the catalogue counts the filled bytes as equal
non-relocation bytes, as for the other unwind shards.

## Method

1. `extract.py plan` lists the order book windows whose FDE or table no data window covers, and the packets that hold their source. The windows of
   the unwind sweeps (lane of #11364) are left out because they are registered already.
2. `extract.py commands` runs the build commands of such a packet in the throwaway overlay of
   [RE-002-i11364-unwind-sweep-w3](../RE-002-i11364-unwind-sweep-w3/README.md) (no network, node not executable) and keeps each object;
   `extract.py crates` builds a Cargo harness. The matcher is that of
   [RE-002-node115-unwind-data-windows](../RE-002-node115-unwind-data-windows/README.md): equal record hash, equal size, code equal outside
   relocation fields with at least 8 bytes outside them.
3. [register.py](register.py) and [hdr.py](hdr.py) run the registration scripts of
   [RE-002-i11364-sweep-unwind-data-windows](../RE-002-i11364-sweep-unwind-data-windows/README.md) on these records. The table address L is read
   from the node FDE, so the LSDA pointer only repeats the node; the table at L is compared byte for byte.

Two causes gave equal code with another record:

- **Padding of the last record.** LLVM pads the last FDE of an object to 8 bytes and the others to 4. If a packet's source defines the function last
  in its codegen unit, the record can have four bytes more than in the node. `--tail` ([rustc_tail.py](rustc_tail.py)) builds the crate a second
  time with two more functions at the end of each source file. The packets' own sources do not change.
- **A callee that cannot unwind.** The writers of the book user state (0x23f9980 and eleven others) had a stand-in for the conversion that could not
  panic, so the exception table lacked one call site. The source of
  [RE-006-i3915-book-user-state-encoders](../RE-006-i3915-book-user-state-encoders/README.md) has one that can, and gives the node's tables.

## Limits

- The binding is the code, not its call targets.
- Equal code, but a different record in every build so far: `extract.py` prints these with the cause (padding, call sites or frame layout), for example
  0x5a10870 and 0x5a10b10 (call sites), 0x54c9c70 and 0x54ca190 (frame and table).
- Builds had a limit of 420 seconds, 900 with `--tail`. 13 packets were cut off there, and some Cargo harnesses need packages that are not in the
  local cache (`indexmap` 2.10.0), so some records may still be found.

## Reproduce

```sh
p=research/work-items/RE-006-i3915-orderbook-unwind-data
python3 $p/register.py --check && python3 $p/register.py --self-test
python3 $p/hdr.py --check && python3 $p/hdr.py --self-test
python3 -m unittest tests.test_orderbook_unwind_data_3915
(cd $p && sha256sum -c MANIFEST.sha256)
# builds: about an hour, offline; records go to work/i3915-unwind-data/extract
python3 $p/extract.py plan && python3 $p/extract.py missing
python3 $p/extract.py commands PACKET... [--tail]
python3 $p/extract.py crates research/work-items/RE-006-i3915-book-user-state-encoders/harness
python3 $p/register.py && python3 $p/hdr.py
```

Output of the checks: [offline.log](offline.log).
