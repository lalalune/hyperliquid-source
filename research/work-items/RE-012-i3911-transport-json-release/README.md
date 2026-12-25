# RE-012 #3911: the two JSON readers of the IP limiter configuration, compiled with serde_json 1.0.152

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run.
- One registry row changes its source: 0x526d450. No owner, no tag and no gate changes.

## Question

0x526d450 (1,475 bytes) reads `struct AlertConfig` when the IP limiter configuration is loaded again. Its only build used serde_json 1.0.154, and there the
operand at +1302 leads to the panic Location `read.rs:597:9`. #115 has `read.rs:570:9`, which 1.0.151 and 1.0.152 give. Is the body of #115 also what the
same source gives with the published 1.0.152?

0x477ad40 (3,723 bytes) reads the same struct at the start. [Its packet](../RE-012-i3911-alert-decoder/README.md) builds with 1.0.152, but the later packet that recorded the
content of its operands compiled 1.0.154. What do the operands of the 1.0.152 build lead to?

## Method

[build.sh](build.sh) compiles both, offline, with rustc 1.95.0 for `x86_64-unknown-linux-gnu`:

| Build | Function | Source | serde_json |
| --- | --- | --- | --- |
| `reload` | 0x526d450 | `src/` of [RE-002-node115-elf-json-struct-readers](../RE-002-node115-elf-json-struct-readers/README.md), no file changed; [harness/](harness/) only names another release | 1.0.152 |
| `initial` | 0x477ad40 | [build.sh of RE-012-i3911-alert-decoder](../RE-012-i3911-alert-decoder/build.sh), unchanged | 1.0.152, from `src/net-utils/Cargo.lock` |

`src/global-constants/vendor/serde_json-1.0.152` is the published source: every file in it equals the one in the crates.io archive
(SHA-256 `1741ab7a6cc54a03a89b5d563ed60075c277d9e3cfa73ad0c1f23f23974703c6`; two of its 89 files are not vendored). No library is edited, no pass is added and no LLVM option is set.
[cross/](cross) keeps the objects that would be linked, so no Linux linker or C compiler is needed. It is the folder of the same name in
[RE-011-i3917-bridge-json-release](../RE-011-i3917-bridge-json-release/README.md) with one addition, the variable `REMAP`.

`--remap-path-prefix` gives the folder of serde_json the name that #115 shows, `/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json`. The folder is therefore read from #115.
The file name, line and column of each Location come out of the library source.

[release.py](release.py) finds the function by its code, fills its fields and compares. **The fields are filled with the destinations read from #115** (the owner's
decision of 2026-12-17). What each compiled operand refers to is followed in the objects and compared with #115 at that destination.

## Result

**0x526d450 comes out of the build with serde_json 1.0.152 with its 1,475 bytes equal to #115 outside the 48 relocation fields, and its content agrees.**

| | 0x526d450 | 0x477ad40 |
| --- | ---: | ---: |
| bytes | 1,475 | 3,723 |
| raw-equal before the fields are filled | 1,285 | 3,455 |
| relocation fields | 48 | 69 |
| data operands | 14 | 21 |
| their compiled content equals #115 | 14 | 21 |
| of these, panic Locations of serde_json, whole path, line and column | 5 | 9 |
| calls to a function whose compiled code equals #115 outside its own fields | 26 | 44 |
| calls to a function of the same name with other compiled code | 6 | 1 |
| calls into jemalloc, only the name is known | 2 | 3 |
| destinations that [read-fields-wave1](../RE-006-node115-transport-4of4-dec24-read-fields-wave1/README.md) had derived without reading the window; all agree | 45 | 30 |
| unwind record: range, frame program, CIE, personality, exception table, types | equal | equal but for four bytes of padding |

- Locations of 0x526d450: +1302 `read.rs:570:9`, +1315 and +1356 `de.rs:1849:17`, +1328 and +1341 `de.rs:1838:17`. The last four were equal in line and column with 1.0.154 too, but
  their path had not been compared.
- The padding of 0x477ad40 only says that the function is the last in its object. The registered verdict for its record, "equal", comes from
  [unwind-wave3](../RE-006-node115-transport-4of4-dec24-unwind-wave3/README.md) and stays.
- *Negative control.* The build with 1.0.154 has the same code (SHA-256 `2f66116b...` before its fields are filled). Of its five Locations exactly one, +1302, contradicts #115. `release.py --self-test` requires that.

The row of 0x526d450 now points to [placed.bin](placed.bin). The row that stood before is kept whole in `prior_candidate`. No raw-equal byte is gained or lost.
The row of 0x477ad40 does not change: its body already comes from a 1.0.152 build. [comparison.json](comparison.json) has the content of each operand of both functions
in the fields that `records.py` of the [content audit](../RE-001-node115-operand-content-audit/README.md) reads, and [compiled.json](compiled.json) has the descriptors of its `lib.py`.

## The seven calls whose compiled callee is not the one of #115

The callee has the right name, and other packets register it at the destination, but this harness inlines differently into it:

| Callee | Calls | Compiled here | #115 | Registered by |
| --- | --- | ---: | ---: | --- |
| `Deserializer::peek_error` | 0x526d450 +105 +858 +1065 | 207 | 102, 0x5259050 | [reader error copies](../RE-002-node115-json-reader-error-copies-link/README.md) |
| `drop_in_place<ErrorCode>` | 0x526d450 +981 +1003 | 192 | 242, 0x525c020 | [value cleanups](../RE-002-node115-json-value-cleanups-link/README.md) |
| `StrRead::parse_str` | 0x526d450 +556, 0x477ad40 +403 | 1,069 | 619, 0x5c56b60 | [reserve binding](../RE-002-node115-serde-json-reserve-link/README.md), 1.0.140 and 1.0.154 |

15 other settings were tried for 0x526d450: 8, 12, 24 and 32 codegen units, serde_json in 1, 2, 4, 8 and 32 units, and the older symbol names with 16, 12 and 8 units and with one unit for serde_json.
13 of them give the same body with 14 equal data operands. None gives one of the three callees of #115. With the crate feature `second` (two settings) the body does not appear.
So the body does not depend on these settings, and these seven calls rest on the name and on the other packets.

## Other transport rows with a contradicted release

The question was asked for all 238 counted transport functions, from the landed content audit and from the lock files of the packets in each row chain.

- *A Location or text that contradicts the row's build.* The compiled operands lead to 236 library Locations. 226 have the line and column of #115. Ten do not: 0x526d450 +1302 (this
  packet), three in 0x477ad40 (only the content build used 1.0.154), and three each in 0x2b7a290 and 0x5ab5be0, where the audit compiled lz4_flex 0.14.0 and
  [transport-lz4-release](../RE-006-node115-transport-4of4-dec24-lz4-release/README.md) already has the 0.11.6 build. **So no other row rests on a build that one of its own Locations contradicts.**
- *Weaker, not settled here.* 26 rows have a build with tokio 1.52.3 and none with 1.53.1 in the crate that made them, and their records name tokio. #115 as a whole fits 1.53.1 (247 of 247 Locations,
  1.52.3 only 112). The eight tokio Locations that five of them reach have the line and column of #115, so nothing in the rows contradicts them. Rebuilding with 1.53.1 would remove the doubt:
  0x16e5e20 0x16eee50 0x24a9a20 0x2503400 0x2b698f0 0x2b780d0 0x2b782e0 0x2ced6b0 0x476fb90 0x476fee0 0x47702e0 0x4770730 0x4770830 0x4770c30 0x4770c90 0x4770f40 0x47710e0
  0x4771660 0x47812c0 0x4781450 0x4781880 0x4784d00 0x4784e90 0x5a35410 0x5ab2500 0x5ab3a50.

## Limits

- *All destinations are read from #115.* For three fields of 0x526d450 and 39 of 0x477ad40 no other packet derived the destination without reading it.
- *1.0.151 or 1.0.152.* Both fit every serde_json Location of #115. 1.0.152 was compiled.
- *Type and field.* The struct name, the field name and the integer reading are in the code and its texts. `usize` in one source and `u64` in the other compile to the same.
- *Harness.* The other structs of the crate, its helper functions `keep_*` and 16 codegen units are assumptions of the harness about the node's crate.
- *Allocator.* The harness of 0x526d450 calls `sdallocx` where #115 calls `_rjem_sdallocx`. The operand is named, not compared.
- The object files are not kept. `compiled.json` holds the code, the fields, the compared content and the unwind record taken from them.

## Reproduce

```
CARGO_TARGET_DIR=<folder> bash build.sh OUT   # compiles; needs rustc 1.95.0 and the vendored crates, no network
python3 -B release.py --collect OUT           # compiled.json
python3 -B release.py --check                 # places and compares again from compiled.json and #115
python3 -B release.py --self-test             # corruption controls
```

[offline.log](offline.log) has two builds, the check and the controls. Test: `tests/test_transport_json_release_115.py`.
