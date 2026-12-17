# RE-001 node #115: `L1Map` removal, copies and destruction

Issue #3906. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** 16 small probe programs emit 68 functions that equal 298 complete `.eh_frame` FDEs (103,342 bytes) with no
registered window at discovery. Every byte outside a relocation field and every exception table is equal. The bodies
are relocation-qualified: the 1,671 operand fields are resolved, not placed.

| Family | Windows | Bytes | Role |
| --- | ---: | ---: | --- |
| `drop_in_place`, `drop` | 248 | 60,083 | destructors of maps, rings and rows |
| `clone`, `clone_subtree` | 24 | 27,658 | copies of the compact ring and of the tree |
| `map_remove` | 11 | 8,408 | first-party `L1Map::remove` |
| `bulk_push`, `bulk_steal_right`, `from_iter`, `fold`, `try_fold` | 8 | 5,078 | conversions and tree rebalancing |
| `map_get` | 4 | 1,193 | first-party `L1Map::get` |
| `remove` | 2 | 525 | `VecDeque::remove` |
| `insert_entry` | 1 | 397 | `BTreeMap` vacant entry |

`map_remove` and `map_get` use `src/l1_map.rs` of the [insert packet](../RE-001-node115-alt-l1map-insert/README.md)
unchanged. So `remove` rechecks the tree size after a removal and returns to the ring below 32 rows
in all eleven windows: `0x2dc9ff0`, `0x2dcd5a0`, `0x3ce49a0`, `0x3ce5cf0`, `0x3ce6d20`, `0x3ce73a0`, `0x4ddbc50`,
`0x4ddcd70`, `0x4dddd00`, `0x4dde450` and `0x4ddfa30`.

## Copies of one destructor

rustc emits a small destructor once per codegen unit, and one body can call two of the copies. Five windows do:
`0x3709ea0`, `0x521a4f0`, `0x5225e10`, `0x5226870` and `0x522afe0`. The probe has two copies at the same call sites.
`rebuild.py` labels the second one `#2`, and the test requires both node destinations to be the same function: equal bodies whose
calls reach the same address or, again, two copies of one function.
The [rows packet](../RE-001-node115-alt-l1map-rows/README.md) merged such labels and for that reason left out `0x3709ea0`.

## Method

The comparison is the one of the rows packet: calls go to FDE starts or to the import the source names, one source
symbol goes to one place inside a body, and private constants are compared by content or by panic location. Each file
in `src/bin` is compiled alone, because rustc decides from the whole crate which nested destructors stay separate
functions. Functions shorter than 150 bytes are not searched.

## Unknowns

- Types are layout stand-ins. Many row types share one destructor body: the most common fits 27 windows. Such a match
  fixes the layout of what is destroyed, not its type or name.
- Equal library code does not prove that its caller is an `L1Map`.
- Eight 171-byte windows (`0x2300710`, `0x2300f10`, `0x2302ae0`, `0x23122b0`, `0x2315a50`, `0x594ab90`, `0x594ad80`,
  `0x594c680`) equalled a `u64` to `u64` map destructor outside relocation fields in a larger exploratory build.
  These programs do not emit that body, so the windows are not recorded.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-001-node115-alt-l1map-ops/rebuild.py --build /tmp/l1map-ops
python3 -B research/work-items/RE-001-node115-alt-l1map-ops/rebuild.py
python3 -B -m unittest tests.test_node115_alt_l1map_ops
```

The first command compiles the programs with Rust 1.95.0 and fails if a stored body changes. `--build DIR --write
--discover` repeats the search over FDEs that other packets do not register. Nothing is executed.
