# RE-009 #3910 · Blind relocation placement of the route drop and the block store

- Component: `storage`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. Both windows were already registered as equal outside relocations. This packet places the
  relocations. It changes no registry entry and no gate; the upgrade is ready for the owners of the shards.

## Result

Two windows, 1,508 bytes, equal #115 in every byte after placement ([records.json](records.json), [placed.bin](placed.bin)).

| Window | Bytes | Function | Harness | Fields by rule |
| --- | ---: | --- | --- | --- |
| `0x2ddea30` | 153 | drop of a storage route | `route` ([harness](harness)) | content 3, near 4, known 1 |
| `0x5828a30` | 1,355 | block store | `block` (RE-009-i3910-storage-dec24-block-write) | content 19, sole 6, known 3, near 1 |

## The route drop

The registry had `0x2ddea30` as a copy of `0x5b0d4b0` whose writer and tree drops are others. The harness compiles the
route with the callees of this copy, all in one program:

- the writer drop is equal to `0x2df9c40` outside relocations. Its source shape is that of
  RE-008-node115-consensus-nested-future-drop-bytes;
- the tree drop is equal to `0x247e4e0` outside relocations. The map is `BTreeMap<[u64; 7], [u64; 2]>`, whose layout is
  that of the registered probe type. With four codegen units it is exact. With 3, 5 or 6 two adjacent instructions are
  swapped, and the same lookup finds another function (`0x5bd2f30`).

## Method

The windows are `0xCC` in the image used for the lookups. [known.py](known.py) adds two rules to
[ranges.py](../RE-006-node115-transport-4of4-dec24-raw-equal-wave7/ranges.py):

1. `known`: four stand-ins of the harnesses get the function that another packet identified.

   | Stand-in | #115 | Identified by |
   | --- | --- | --- |
   | `Table::row_key` | `0x57c48f0` | storage raw-equal wave 5 |
   | `clock::utc_now` | `0x1629690` (`chrono::Utc::now`) | RE-002-node115-thinlto-constant-references |
   | `Common::write` | `0x58287c0` | RE-009-i3910-archive-forward |
   | `Arc::drop_slow` of the database | `0x1697b60` | RE-009-i3910-storage-relocations-wave4 |

2. `sole`: with only the block store left out, four functions have no reference: `0x4e3a980`, `0x51eb190`, `0x57e3180` and
   `0x5af60d0`. Four compiled symbols are open. The registry labels of three functions name the record writer, the
   release of the block and its encoder. The fourth, the row tracker's `or_insert_with`, follows by elimination.

## Limits

- `near` takes the nearest of equal copies (one copy per codegen unit). The writer and tree drops have three copies each.
  The body came out equal, which a wrong choice would not give.
- The identities under `known` and the labels under `sole` are inputs from other packets, not results of this one.
- `0x51eb190` is still unmatched. Only its place in this window is shown.
- The names and the types behind the route are inferred; the opened file and the database are stand-ins.

## Reproduce

    p=research/work-items/RE-009-node115-storage-4of4-dec24-raw-equal-wave6
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 2 harnesses twice, about a minute
    python3 -m unittest tests/test_storage_4of4_dec24_raw_equal_wave6_115.py

[offline.log](offline.log) is the output of the second command. No lock file names a registry; the route harness is built
with rustc alone.
