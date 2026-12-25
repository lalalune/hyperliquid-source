# RE-015 #3921: User-filter collectors of leadingVaults, userVaultEquities and votes (partial)

- Component: info-api. Issue: #3921. Static comparison only; nothing from the node was run. No gate and no registry change is requested.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `e1e1e73a33`.

**Result: none of the three collectors matches yet.** Two are close, one is not.

| Node function | Query | Node / built bytes | Fixed bytes that differ | Unwind program | Exception table |
| --- | --- | ---: | ---: | --- | --- |
| `0x23703e0..0x2370870` | leadingVaults | 1,168 / 1,168 | 23 | equal | equal |
| `0x2350ba0..0x2350ee4` | userVaultEquities | 836 / 836 | 21 | different | equal |
| `0x235ed60..0x235f179` | votes | 1,049 / 1,055 | lengths differ | different | different |

What does agree, outside relocation fields, with equal unwind program and exception table:

- The three calling closures `0x2a55b20`, `0x2a49ce0` and `0x2a3b6a0` (6,627 bytes). They now call real `filter_map(..).collect()`
  bodies in place of the stand-ins of RE-012-node115-user-query-reads. The call operands bind the collectors to the three addresses above.
- `0x29debe0..0x29deddd` (509 bytes), the filter closure of userVaultEquities, written as an ordinary closure in the collector.
  One constant differs: the error vtable at `0x648c5f8` has size 112 and alignment 16, the stand-in error type has alignment 8.
  `verify.py` prints this as `DATA GAP`. The body is already registered from RE-007-node115-dex-registry-px-time, so it adds no bytes.

## Observed

- All three take the reply in RDI and a pointer to {0x48-byte map iterator, captures} in RSI. First word 2 means two row slices, otherwise a B-tree
  iterator. The first hit allocates four rows; later rows grow through `0x231e050`; an empty result is {0, 8, 0}.
- `0x23703e0`: rows of 0xd0 bytes, value at +0x18, tree step `0x2390bf0`, capture `&user`. A row is kept when the 20 bytes at value+0xa0 equal the user
  and the byte at value+0xb4 is zero. Output: the string cloned from value+0x20, then the 20-byte key at +0x18; 0x30 bytes.
- `0x2350ba0`: same map; captures `&user`, chain. `0x29debe0` returns a tag and a 40-byte row {f64, u64, 20-byte key}.
- `0x235ed60`: rows of 0xa0 bytes, value at +0x20, tree step `0x238d950`. The map at value+0x30 is searched by the user through `0x1d65820` (tree) or
  `0x24c53b0` (ring, 40-byte rows, vote at +0x18). Output: 32-byte key, u64, byte; 0x30 bytes.

## The differences

- `0x23703e0`: all 23 bytes lie at +0x19b..+0x1b3, where the first row is stored. The node stores the string length and the key first, then capacity and
  pointer; the build stores capacity and pointer first. Same instructions apart from the base register of those two stores. In the loop both use one order.
- `0x2350ba0`: only stack offsets differ. The node lets the first row share its slot with the later closure results (frame 0xf8); the build keeps
  them apart (frame 0x118).
- `0x235ed60`: frame 0xc8 against 0xe8; the build reads the two vote fields in the other order and spills the byte in the loop.
- `open.json` and `open.bin` keep the built bodies, their relocations and every differing offset. For the two collectors of equal length it
  also lists the node destination of each symbol.

## Build devices

- `-Cllvm-args=-import-instr-limit=60` at 16 units. With default options the B-tree step is imported and inlined into the loop and the collectors are
  1,707, 1,356 and 1,942 bytes. The node calls the step out of line. RE-001-node115-l1map-values-collect-v184 needed a similar device.
- Six units without any option also gave 23 and 21 differing bytes for the first two; votes was then 1,429 bytes. Seen while working; those objects are not kept.
- The limits 40 and 20 and other unit counts with this option were **not** tested: free disk had fallen below the required floor and those builds did not run.
- `equity` and `time` (`0x44ab020`, `0x44acdc0`) and the lock helpers are placeholders in the `sampler` crate, as `records.json` states per symbol.

## Callers (`callers.py`, direct calls and relocated slots)

| Function | Called from |
| --- | --- |
| `0x23703e0` | `0x2a55b20` twice, `0x2b80e80` once, `0x2c75620` once |
| `0x2350ba0` | `0x2a49ce0` twice |
| `0x235ed60` | `0x2a3b6a0` twice |
| `0x29debe0` | `0x2350ba0` twice |

- `0x2350ba0`: its only caller is the userVaultEquities read closure, registered as info-api. `owners.tsv.gz` gives sysroot:std by the rule
  callers-dependency, because it also assigns that caller to std from library locations.
- `0x29debe0` is registered under dex-registry, but its only caller is `0x2350ba0`. That supports info-api for the use, not for the defining module.
- `0x23703e0` is shared: an info-api closure, `0x2b80e80` (owners.tsv: dex-registry, a lead; it is in turn called by the info-api collector `0x2380f50`
  and by `0x2b7d0a0`) and the exchange function `0x2c75620`. A shared chain method is the likely source. The caller list does not decide the owner.

## Inferred and unknown

- Inferred: all names, and that one filter closure per query is collected directly. Reply field names are not taken from the binary.
- Unknown: what causes the store order and the slot sharing above. The unit in which `&mut F::call_mut` and the iterator step are optimized is a guess, not a finding.
- Not tried: a flat `([u8; 32], u64, u8)` votes row, other row shapes for votes, a 16-byte aligned error type.

## Reproduce

```sh
python3 -B research/work-items/RE-015-i3921-user-row-collectors-115/verify.py --controls
HLM_TARGET=<folder> python3 -B research/work-items/RE-015-i3921-user-row-collectors-115/verify.py --rebuild
python3 -B research/work-items/RE-015-i3921-user-row-collectors-115/callers.py
```

A fresh build needs about 440 MB, mostly jemalloc. The records were written from the objects of a finished build (`--objects`). `--rebuild` itself was
**not** run after packaging, because of the disk floor. `offline.log` holds the output of the commands that were run.
