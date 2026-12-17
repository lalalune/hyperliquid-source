# RE-009 (#3910): storage residual FDE census

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

This packet measures what the storage identity gate still lacks.
It reruns the unchanged RE-001 component-denominator algorithm
(`research/work-items/RE-001-node115-component-denominators/verify.py`) against
the byte-window registry at commit `813e94283`. It keeps the FDEs assigned
disjointly to `storage` and subtracts the registered node115 windows. It
registers no windows and does not change any gate.

## Result (from `offline.log`)

| | FDEs | Bytes |
| --- | ---: | ---: |
| Storage disjoint denominator (static lower bound) | 113 | 59,788 |
| Covered by registered windows | 82 | 31,689 |
| **Residual, unregistered** | **31** | **28,099** |

The RE-001 packet published 103 FDEs and 53,136 B for storage at its own,
older registry. The algorithm grows the denominator as registered first-party
windows seed ownership, so the two numbers measure different registry states.

## Residual groups

Every row comes from `residual.json`: referrers are direct call or RIP-LEA
sites, and GOT destinations are resolved through `.rela.dyn` to the registered
label at that address.

| Group | FDEs | Bytes | Observation |
| --- | ---: | ---: | --- |
| db_home.rs bodies | 0x4468e30, 0x25d3f20, 0x59ffa30 | 9,894 | Locations `db/src/db_home.rs`, btree `map.rs`, `once.rs`; GOT calls to `Storage is_dir` 0x1500a60 |
| db_hub table constructors | 0x3d4c7c0, 0x3d4cbe0, 0x3d4d000, 0x57c58d0, 0x57c5cf0, 0x57c6110 | 6,336 | `db/src/db_hub.rs` + `once.rs`; see the partial [db_hub constructor packet](../RE-009-node115-db-hub-table-constructor/README.md) |
| Owned/core open | 0x57c6530, 0x4524660 | 4,095 | `owned_db_home.rs`, `rocks_db.rs`, rocksdb `db_options.rs`; see the partial [core L1 open packet](../RE-009-node115-core-l1-open-instance-sharing/README.md) |
| db_hub.rs formatting paths | 0x38b3ad0, 0x4e33ef0, 0x5165970 | 2,531 | 0x5165970 is called only from 0x4e33ef0 and has the shape of `BTreeMap::from_iter` over 16 B elements (insertion sort under 21, GOT driftsort otherwise, 0x70 B leaf) |
| Block reader blocking task | 0x2b2be60, 0x2ab9190, 0x2698f40 | 2,333 | `db/src/block_reader.rs` + tokio blocking task Locations; 0x2698f40 is the [point reader](../RE-009-node115-point-reader-shape/README.md) |
| BTreeMap Debug pairs | 0x457dcf0, 0x5431b10, 0x23377f0 (181 B) and 0x41c6d50, 0x50ede10, 0x25f8440 (585 B) | 2,298 | Each 181 B body is referenced once from one db_home.rs body above, writes "{", calls its own 585 B loop and writes "}" |
| Drop with Arc database | 0x5b0a510, 0x5b0d4b0, 0x5b27940 | 459 | All referenced from 0x5b57a00; GOT call to `Arc database release` 0x1697b60 |
| Checkpoint helper | 0x1696120 | 100 | Referenced twice from 0x1698c00 |
| Thunks | 0x46dcf90, 0x56161a0, 0x1695cd0, 0x1698d10 | 53 | Tail jumps through GOT to registered `std::io::Error` Debug (0x5ca7ea0, two thunks), anyhow `ErrorImpl::debug` (0x14566a0) and `Formatter::pad` (0x167fa70) |

## Inferences (not byte-proven)

- The 585 B loops call 0x44dbc00 for both key and value. That body loads a
  `String` pointer and length and tail-jumps to `str` Debug. So the three pairs
  are most likely `<BTreeMap<String, String> as Debug>::fmt` with an outlined
  `DebugMap::entries`. The referrer passes the map in a `fmt::Arguments` that is
  followed by `format_inner` and an anyhow construction (0x43030c0), which fits
  `anyhow!("...{:?}...", map, ...)`.
- The thunks fit `<&std::io::Error as Debug>::fmt`, `<&anyhow::Error as Debug>::fmt`
  and `<&String as Display>::fmt`. At 9 to 23 B they are below the 48 B gate
  that the crate censuses use, so a masked byte match alone would not identify
  them.

## Unknowns and next steps

- None of the 31 residual FDEs has a reproducing rebuild yet. Most are generic
  sysroot or tokio instantiations whose inlining depends on the CGU of the
  first-party caller.
- The denominator is a static lower bound and inherits the RE-001 limits:
  indirect calls, vtables and multi-component inlined helpers are not
  attributed.

## Reproduce

```sh
make fde-index
python3 research/work-items/RE-009-i3910-storage-residual-fdes/residual.py --generate
python3 research/work-items/RE-009-i3910-storage-residual-fdes/residual.py --check
```

`--check` needs only the target and the registry. It re-hashes every residual
body and reports how many have been covered by windows registered since
generation.
