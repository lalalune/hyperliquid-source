# RE-009 #3910 · Storage dependency formatter paths in node #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question is which concrete `fmt::Write` methods the 43 dynamic
`fmt_write` PCs in [indirect-dep](../RE-009-i3910-indirect-dep/README.md)
can call on specific observed construction paths. The target was read as
data only.

**On the checked paths**, 20 PCs have one writer, six have conditional
destinations and 17 are excluded. All 43 global bindings remain open.
This packet does not change registry ownership, byte windows, normalization
masks, gate status or the earlier eight first-party
[formatter paths](../RE-009-i3910-formatter-paths/README.md).

| Observed producer family | One writer | Conditional | Excluded |
| --- | ---: | ---: | ---: |
| Three checkpoint failure diagnostics | 9 | 0 | 6 |
| Affected validators and request reasons | 2 | 0 | 4 |
| Two book-order set specializations | 0 | 4 | 4 |
| Five retry producers, two Serde i32 branches | 3 | 0 | 0 |
| MessagePack decode and encode errors | 6 | 0 | 0 |
| Panic after a Display error | 0 | 1 | 2 |
| Shell quoting | 0 | 1 | 1 |

## How the method is selected

The reused checks follow the aligned argument array through `0x1680500`.
A default `0xc0` tag stores `0x60000020` at Formatter +16. The program
advances through literal runs and invokes each callback at
`args + 16*i + 8` from `0x1680666`. The Formatter receives the data and
metadata words at offsets 0 and 8. The following are the immediate
`write_str` destinations from metadata +24. They are distinct from
the tables that select the callback itself.

| Metadata | Method | Condition |
| --- | --- | --- |
| `0x63f3d50` | `0x141e8f0` | Ordinary String formatting via `0x141e3a0` |
| `0x6433888`, `0x6482698`, `0x64b0ec0` | `0x14cd3b0` | Inner writer with initial byte budget `0x2710` |
| `0x64c30f8` | `0x5ca92d0` | Panic counter returns AL=2 and materializes the payload in a String |
| `0x64c2ec0` | `0x5ca5c70` | AL=0 and abort output reaches the payload after earlier writes to descriptor 2 |

The nested panic branch AL=1 bypasses the original payload. The bounded
writer skips output after exhaustion and backs up to a UTF-8 boundary
on truncation. While forwarding, it loads the outer Formatter's +8 word
and dispatches that table's +24 method. A forwarded destination can differ
from the immediate method counted above.

### Sets and the checkpoint branch

Each of `0x25d3f20`, `0x4468e30` and `0x59ffa30` calls `0x15623e0`
via `0x64e1208`. A zero result word at `rsp+0xa0` selects the observed
`no checkpoints to load` branch. The diagnostic references `rsp+0xa8`.
These are different offsets. The first zero does **not** prove that the set
formatted from the second offset is empty.

| Producer reference | Outer callback | Bound table | Set | Entries |
| --- | --- | --- | --- | --- |
| `0x25d47ae` | `0x2600610` | `0x6433888` | `0x23377f0` | `0x25f8440` |
| `0x446968e` | `0x41ca900` | `0x6482698` | `0x457dcf0` | `0x41c6d50` |
| `0x5a002be` | `0x582a220` | `0x64b0ec0` | `0x5431b10` | `0x50ede10` |

The outer String call supplies `0x43b857`. Each wrapper constructs a
10,000-byte writer, then `0x1688720` forwards the inner `0x435937`
program. Each opening and closing brace uses the bounded method, with
the latter conditional on successful prior writes. These six PCs and
three later commas account for the nine single-writer results.

Seven entries helpers share a testable invariant. Their callers store the
Formatter at state +0, the preceding result at +8 and a zero byte at +9.
The first comma at entries +`0x91` requires that byte to be one.
The newline at +`0xc9` requires Formatter byte +18 bit 7, clear for the
verified default arguments. The first iteration sets state +9 to one.
A subsequent comma at +`0x1c4` requires another item and a successful
preceding result. The checks include the call's reaching stack stores,
the writer register definition and CFG predecessors at the guarded calls.

The other four helpers have dependency-level producers. No Storage startup
reachability is inferred for them.

* The affected-validator argument at `0x2e12d3d` supplies `0x2600110`.
  Request-reason arguments at `0x2e0c488` and `0x2e0c5f5` supply
  `0x25ffd10`. Both install `0x6433888` if the outer diagnostic invokes
  the callback. For the latter, only the `Some` compact branch at
  `0x22f53c8` applies. The later call at `0x22f54e6` is on the
  alternate branch. The outer logger's sink is unresolved.
* Four `book is crossed` panic producers pass Book as argument zero.
  Book forwards its writer to `0x44bac0`. Argument 5 selects the
  `user_states` map, which passes its value table through R8 to
  `0x167e3c0`. After a successful key and colon, `0x167e3fd` invokes
  UserState via +24. Its `book_order_keys` field passes either
  `0x642fdd8` or `0x64b6bc0` to `0x167d950`. The compact dispatch at
  `0x167da09` selects `0x2337730` or `0x5431bd0` respectively.
  The two later commas and the latter set's two brace PCs inherit
  the panic writers. The first set's brace PCs are outside the input list.

### String diagnostics

* Five aligned retry arrays install `0x15eae30` as argument 1 of
  `0x44b859`. Its two bracket calls use the ordinary String method.
* Two branches at `0x1705987` and `0x17059a6` pass Expected metadata
  `0x640bec0` through the invalid-value or invalid-type adapter.
  `0x5c57950` dispatches argument 1 to `0x16f0f90`. Its `i32` tail
  at `0x16f0fa7` uses the same String method.
* Twelve observed loads of `0x64e0a40` supply MessagePack decode
  (`0x5c3ee30`) and six of `0x64e0a48` supply encode (`0x5c3f000`).
  The verifier checks the default programs, argument positions and
  signed-offset tables `0x944260` and `0x944284`. Decode indices 3, 6
  and 8 and encode indices 1, 3 and 4 supply the six direct writer tails
  on valid errors. Other arms do not earn additional site credit.

### Display errors

The reference scan finds 66 metadata loads and 67 conditional branches
into the corresponding panic setups. One setup has two branches.
On the examined paths 54 branches cannot be taken on normal return.

| Prior formatting operation | Excluded branches | Evidence |
| --- | ---: | --- |
| Direct pad | 44 | Default flags bypass width and precision. `0x167fdff` tails to the selected String method whose sole normal return clears AL. |
| Default single callback | 5 | `0x1696d50` or `0x46dd7f0` tails to the same pad. The next program byte terminates successfully. |
| Numeric formatting | 1 | At `0x4492abf` the width word is zero. `0x167e9d0` can emit a sign through +32 and then digits through +24. Both String methods return zero. |
| Floating-point formatting | 4 | `0x1688740` takes its default-precision branch. Zero width leads to `0x167f130`. All five writer calls, including two via a saved register, select +24. Every error exit requires a nonzero result. |

This rules out the one observed guard for `0x1696987` and all 46
observed guards for `0x43ccf57`. The numeric path assumes a valid
template discriminant 0 through 6 at `0x4492049`. All seven table
entries land at decoded instructions. The other mapped switch has five
cells and uses the float exponent and zero-fraction tests. The verifier
supplies only these bounded views to the local CFG reader.

The remaining 13 guards to `0x59dbc37` depend on seven calls to
`0x1456ae0`, four to `0x41c9b70` and one each to `0x5aa86a0` and
`0x5aaa0c0`. Whether they can return nonzero here is open. If they do,
`0x1680c30` uses `0x4304a5` and argument 1 reaches the `Error` callback
via `0x1687260`. The two panic writers are conditional possibilities.

### Shell quoting

A one-byte NUL string view with the quoter option clear is a local
instruction-path witness in `0x15b0450`. The nonempty check retains
this byte, `0x5c67491` stores `0x8000000000000001` and `0x1541244`
sets the failure byte. `0x15b05f8` writes `0x8000000000000000`.
Whether either outer caller can construct such an input remains open.

Two of six observed `0x14cca10` constructors are traced further.
The successful allocation in `0x14cbe80` stores `0x63fa258` in the
first word. Method +8 at `0x14cb630` returns metadata `0x63f99c0`.
Its +24 selects `0x14ca700` (`Nul`) and +32 selects `0x5c66f50`
(the shell-quoting error text).

* `0x4468379` checks the result from `0x15028f0`. Its unwrap error
  uses `0x648c5d8` and `0x1457040`. The default panic argument
  bypasses `0x145684a`, excluding the Debug tail at `0x14ca717`
  on this route. Instead `0x1455e50` selects Display +32.
* The `tar_evm_checkpoints failed` arm from `0x38c40f0` passes
  `0x1457050` through `0x582a220`. If cleanup returns normally and the
  logger formats the argument, `0x1456ae0` selects the same Display
  method with the bounded writer.
* The two `zip_inner` uses at `0x15060c2` and `0x1506182` load
  `0x64e01d0` directly and format into an ordinary String. Thus
  `0x5c66f67` has four checked destinations across the three routes.

## Reproduction and limits

Use Python 3.12 and Capstone 5.0.7. From the repository root run

```sh
cd research/work-items/RE-009-i3910-fmt35
shasum -a 256 -c MANIFEST.sha256
python3 -BO verify.py --scalar
```

`--root` accepts the repository path when the packet is moved.
Without `--scalar` the verifier uses NumPy if installed. Both runs
recover identical [records.json](records.json) bytes. [local.log](local.log)
records the accelerated run. [boat.log](boat.log) records a scalar
Linux replay on one CPU at nice 17. The verifier checks 3,444 distinct
instruction PCs across the proof, 203 covering FDEs, 72 relocation
slots and 19 format programs. All 34 in-memory negative controls must
fail their own predicates. The source ELF remains unchanged.

The prior site list, imports and target digest are pinned. The census
queries 56 addresses for near branches, RIP-relative operands and
dynamic relocation slots. It finds 134 code references and 18 slots.
No candidate displacement lies outside an FDE. Computed addresses,
interior aliases, independent indirect callers and alternate programs
are outside that census. In `records.json`, `sites` keys are start and
PC, `paths` names the observed producers, `instructions` stores raw hex
and decoded operands, `fdes` stores FDE address, exclusive end, size
and body digest, and `relocations` stores type and destination. Path
edge lists include relevant tables and call sites in addition to functions.

These are selected-path proofs under valid argument layouts, ordinary
callee-saved registers, successful prior callbacks where necessary,
unchanged writer metadata and flags, normal cleanup and nonreturning
panic or allocation failure. The verifier follows explicit stack and
register definitions at the documented joins. It does not model arbitrary
aliasing, every possible handler or every way to enter a callback. No
execution frequency, upstream input feasibility, new compiled-body
match or full component equivalence follows.
