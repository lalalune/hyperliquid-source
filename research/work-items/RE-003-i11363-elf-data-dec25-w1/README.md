# RE-003 #11363 · Relative relocations predicted from code (Dec 25, wave 1)

- **Target**: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Question**: which open `.rela.dyn` records follow from offline builds and the code of the node, without reading `.rela.dyn`?
- **Toolchain**: rustc 1.95.0, `--target x86_64-unknown-linux-gnu`; no registry dependency
- **Static only**: the node is parsed, harness crates are compiled, nothing is run
- **Claim status**: observation. No `.text` credit and no acceptance gate is requested.

## Result

37 new `R_X86_64_RELATIVE` records, **888 bytes** in 31 windows. The engine made 593 predictions: 543 equal records that other
shards already cover (4 of them since `RE-002-i11363-rela-dyn-rust-forward-w6` landed first), 0 are wrong, and 13 (three slots) contradict each other and are not used.

| Rule | New | Already covered | Contradicting |
|---|---:|---:|---:|
| `fn-only`: one node function has the code | 12 | 36 | 0 |
| `fn-content`: the data that operands reach leaves one | 4 | 2 | 0 |
| `fn-operand`: direct operands give one address | 2 | 0 | 0 |
| `fn-near`: the methods stand next to the function that loads their table | 4 | 0 | 13 |
| `ro1`: the constant occurs once in `.rodata` | 1 | 333 | 0 |
| `.got` slot, target by `fn-only` / `fn-content` / `ro1` | 12 / 0 / 2 | 167 / 5 / 0 | 0 |

## Method

`forward.py` holds the rules and never reads `.rela.dyn`; `packet.py` compares its output with the section. The slot address comes
from an operand of a function with one possible address, the target from the symbol that the compiled relocation names.

The objects are those of 48 harness lines of `RE-003-node115-elf-data-core-dec24-w1` (`builds.tsv` here). Their digests equal the
ones that its two-build check recorded; 16 other object sets on disk did not and were left out.

## What did not work

- Placing a table by every possible address of the function that loads it: 394 wrong predictions in three builds.
- Taking a function as known when only its callees exclude the other copies: 2 wrong targets. Not used.
- Placing a `.got` slot by a function that only its data singles out: 1 wrong prediction, in a slot with a contradiction. Not used.
- Distance alone (4 KiB, factor 16): 155 right and 0 wrong in two builds, but 222 right and 21 wrong with 60 more. Small wrappers
  differ only in the table they load, so one compiled table was placed at up to 34 addresses. `fn-near` therefore demands every
  method of the table and a single matching address. It was fixed before two unseen builds were scored (12 right, 0 wrong, 3 slots
  contradicting). Its support is thin: treat its 4 records as the weakest here.

## Limits

- The yield is low. 13,104 open records point to functions under 40 bytes that have near twins, which these rules cannot tell apart.
- `.rela.dyn` order is not derived: a record is compared where the node has the one for its slot.
- `--check` tests the records, operands and targets against the node. Repeating the predictions needs the builds.

## Reproduce

```sh
cd research/work-items/RE-003-node115-elf-data-core-dec24-w1 && python3 -B rebuild.py 5 21 58 213   # and the others of builds.tsv
python3 -B research/work-items/RE-003-i11363-elf-data-dec25-w1/forward.py work/elf-data-core-dec24-w1/objects OUT 5 21 58 213
python3 -B research/work-items/RE-003-i11363-elf-data-dec25-w1/packet.py --generate OUT
python3 -B research/work-items/RE-003-i11363-elf-data-dec25-w1/packet.py --self-test
```
