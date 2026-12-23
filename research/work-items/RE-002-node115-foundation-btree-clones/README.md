# RE-002 node #115: BTreeMap copies for eight row layouts

Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** The probe crate in `src/`, compiled with Rust 1.95.0, emits eight functions that equal 12 complete `.eh_frame` FDEs
(15,191 bytes). All are `BTreeMap::clone::clone_subtree` of the Rust `alloc` library (`dependency: rust-alloc`). Every byte outside a
relocation field and every exception table is equal, referenced constants are equal, and each of the 335 relocation
fields resolves consistently (one source symbol, one destination). No first-party credit and no gate.

| Windows | Bytes each | Stand-in key | Stand-in value |
| --- | ---: | --- | --- |
| `0x523a880` | 2,099 | 20 bytes | two strings, 20 bytes, a word, a half word, one byte |
| `0x245d980`, `0x5215300` | 1,318 | 20 bytes | a word and nine words |
| `0x5232960` | 1,198 | 20 bytes | 21 bytes, then three half words |
| `0x2468590`, `0x522dd50` | 1,171 | two words | a float and two groups of three half words |
| `0x5239be0` | 1,168 | 20 bytes | a vector whose items are copied out of line |
| `0x520f600` | 1,159 | three half words | a vector whose items are copied out of line |
| `0x5239230` | 1,154 | 20 bytes | three half words and a float |
| `0x24668a0`, `0x52133e0`, `0x522ea30` | 1,145 | 20 bytes | three half words and a word |

## Observations

- The order in which the loop reads the value fields follows the order of the fields in the source, not their order in memory. `0x24668a0`
  needs a type whose `[u32; 3]` is written first and stored after the word; with a fixed memory order the same length comes
  out with other instructions (control in `offline.log`).
- `0x5239230` is the same layout as `0x24668a0` with a float: the word travels through an XMM register.
- `0x245d980` copies the nine words after the first one as a single 72-byte block. Two arrays give 1,436 bytes.
- `0x5232960` copies 21 bytes as one block. A 20-byte array and a flag give 1,217 bytes.
- The probe also gives the four 1,125-byte copies `0x521f930`, `0x52273c0`, `0x522d510` and `0x5236aa0` (key: two `L1Map`s, no value).
  Another packet registered them first (`node115-set-clone-subtree-*`), so they are not claimed here.

## Method and controls

Two builds, with 256 and with 4 codegen units, each give all 12 windows. `offline.log` was recorded with the four 1,125-byte copies still included and holds the raw output of the build, the
comparison of both builds, the replay, the test and eight controls that change one thing each. Seven miss their window. The
eighth, a plain byte instead of the one-byte enum in `0x523a880`, gives the *same* code, so the type of that byte is not established.

## Unknowns

- Types are layout stand-ins chosen until the code was equal. A match fixes sizes, offsets, the grouping and order of the copied
  fields and which copies are separate functions; not the types or their names. The items behind the two vector rows are plain words
  with their own copy function; the vector copy `clone_subtree` calls is not claimed here.
- The owners of the maps are not established.
- Seen but not claimed: `0x5228440` (a tree as value, 1,445 bytes) and `0x521b040` (a 272-byte key, 1,158 bytes) have equal
  bodies outside relocation fields, but one destructor of the probe would need two destinations in the node.
  `0x5235990` has the instructions of a 32-byte key with a 128-byte value copied out of line and differs in one stack slot
  (1,486 bytes, probe 1,489).
- Still different: `0x52180c0` (1,080 bytes; 1,043 for every two-byte value tried), `0x5235f60` (1,166; 1,176), `0x245c420`
  (1,175; 1,202), and the trees whose value holds an `L1Map` next to other fields (`0x5213f40`, `0x5227db0`, `0x5211940`,
  `0x521e020`, `0x520e000`, `0x246b5e0`, `0x52346e0`, `0x5210640`, `0x521bdc0`, `0x5220460`, `0x5223ae0`).

## Reproduction

```sh
python3 -B research/work-items/RE-002-node115-foundation-btree-clones/rebuild.py --build "$TMPDIR/btree-clones"
python3 -B research/work-items/RE-002-node115-foundation-btree-clones/rebuild.py --compare-builds "$TMPDIR/btree-clones"
python3 -B research/work-items/RE-002-node115-foundation-btree-clones/rebuild.py
python3 -B -m unittest tests.test_node115_foundation_btree_clones
```

The first command compiles both builds and fails if a stored body changes. The third needs no compiler. Crates come from
vendored copies in this repository. Nothing is executed. The probe source is MIT.
