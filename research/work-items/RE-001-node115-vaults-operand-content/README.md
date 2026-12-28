# RE-001 #3925 · Operand content of the 272 vaults functions

Component `vaults`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The file is read as data and never run. Registry of commit `6f0264af00`. Part of #3925.

Question: what does every data, call and GOT operand of the 272 functions of the
[vaults list](../RE-001-node115-vaults-binary-inventory/) refer to in our compiled objects, and what does #115 have there?

A registered window can be raw-equal although its source is wrong, because the bytes of relocation fields were put in from #115 or from
placements. **Such a value is not counted as proof here.** 7,427 of the 7,585 operands had such a field; the column *put in later*
says how they stand now. "Equal" in this packet always compares the object that our compiler referred to with the bytes of #115 at the address.

## Result

231 of 272 windows were built again (44 builds of packet harnesses are used). Of 7,585 operands 4,708 are equal by content and 248
by symbol name only. In 96 windows every operand is in one of these two groups (`0x1828160`, `0x2fadfe0`, `0x4801510` have none and are not in that number).

| Class | data | call | GOT | put in later | Meaning |
| --- | ---: | ---: | ---: | ---: | --- |
| equal (content) | 1,765 | 1,541 | 721 | 3,944 | same bytes, table, `Location` or function body, and equal operands below it |
| only the build path (content) | 381 | 282 | 18 | 667 | the same panic `Location` (file, line, column) with another directory in front, directly or below a callee |
| external symbol of the same name (name) | 0 | 0 | 246 | 242 | the build imports the function; the registry has the same symbol at the address in #115 |
| std function, its ThinLTO form in another packet (name) | 2 | 0 | 0 | 2 | the same symbol; a landed packet links this body from its own objects |
| path or line differs | 88 | 0 | 0 | 87 | a panic `Location` of another file or line |
| same function by name | 0 | 233 | 20 | 234 | the same function, compiled to another body, in it or below it |
| same generic by name | 0 | 194 | 1 | 190 | the same generic function for another or an unknown type |
| equal body, below it differs | 0 | 224 | 14 | 232 | the callee has the body of #115, but an operand of it does not |
| equal body, below it open | 0 | 161 | 0 | 160 | the same, but not decided |
| own stand-in, another body | 26 | 166 | 87 | 273 | our callee, vtable or initializer is a stand-in with other code; it cannot be compared |
| differs | 9 | 38 | 0 | 41 | another content |
| no build has this body | 386 | 738 | 244 | 1,355 | no build of this packet gives the window |
| all | 2,657 | 3,577 | 1,351 | 7,427 | |

The [operand audit](../RE-001-node115-five-operand-audit/) had left 1,414 data operands of these windows without a compiled content: 1,006 are
now equal by content, 2 by name, 74 were built and are not equal, 332 have no build. 28 windows are not in that audit; they are here. Calls and GOT operands were in no audit.

[operands.tsv.gz](operands.tsv.gz) has one line per operand: window, offset, kind, address in #115, class, build, our object, the object of #115.

## The current list (262 functions)

The list has changed since: three `user_states` writers (`0x2940610`, `0x44fad20`, `0x4e0c820`) went to vendored code and the three createVault
handlers (`0x2bdd3b0`, `0x54a45a0`, `0x54a4cb0`) to exchange; three clones of `Vault` (`0x51d10d0`, `0x50f8a80`, `0x561de40`) joined.
[current.py](current.py) counts again for the list as it is in the inventory; [current.json](current.json) has every number.
The [seven library bodies](../RE-001-i3925-vaults-library-boundaries/) remove a further 232 operands. In all 13 bodies leave with 337 operands and the clones bring 58.

| | operands |
| --- | ---: |
| all | 7,306 (7,585 - 337 + 58) |
| equal by content (*equal* 4,000, *only the build path* 672) | 4,672 |
| equal by symbol name only | 237 |
| **not shown to be equal** | **2,397** |
| of these, no build has the body (30 functions) | 1,168 |
| value put in later, all classes | 7,157 |

In 98 of the 262 functions every operand is equal by content or name; three have no operand.

The clones are not in `compiled.json.gz`. Their operands are decoded from #115 again and classed from the relocation records of their own
compiled objects: 34 equal by content (17 calls of four std functions whose bodies this packet found equal, 8 panic `Location`s, 9 imports), 12
equal by name (allocator), and 12 calls of our map, set and ring clones and the map cleanup, for which no packet compares the content of the callee. The
addresses of these 12 were read from #115 ([placement](../RE-001-i3925-vaults-clone-placement/)), so they are no proof.

The [subaccount lookups](records/tracker/) supply six more operands.
Both call the same two helpers. The comparison follows the 20-byte address
through the library hash and the reverse index, including the shared writer
and the table's error paths. Three references are equal and three differ
only by build path. Changing the writer's register choice at +35 loses both
hash references. This brings both functions into the count of 98.

The [six later builds](records/operands.tsv) supply all 55 operands at
`0x22a79f0`, `0x276ef80`, `0x2ed8c30`, `0x36cb530`, `0x4515ea0` and `0x4d43240`.
The three VaultSpotMode readers refer to the buffer error, the record name
and the D/U variant table. The two ParentVaultState writers use mptc and ptc.
The VaultRelationship writer uses type and data and three descriptors naming
normal, child and parent. The comparison follows the pointers in those
descriptors and checks lengths and discriminants. It finds 26 equal operands
and four serde_json source locations differing only by build directory.
The other 25 remain unproven. Eight point at stand-ins, two differ and 15
have matching callee bodies with differing (seven) or unresolved (eight)
references below them. No additional function qualifies as fully equal.

Two independent builds produced the same [comparison graph](records/compiled.json)
and keys. The graph uses the existing eight-level capture, published library
alternatives and the original name table. The capture replaces each byte of
the local checkout prefix in the two compiler paths with an underscore.
The comparison uses the same path rule as the historical audit. It requires
the complete original operand set, a relocation for each operand and matching
function size and body outside compiler relocation fields. It refuses to
replace any previous classification other than a missing build. All 32
new mutations lost credit. See [the offline results](records/offline.log).

To repeat, use the locked offline Rust 1.95.0 builds from
[enum readers](../RE-001-i3925-vaults-enum-readers/) and
[record names](../RE-001-i3925-vaults-record-names/) and their build directories.
From the repository root run

```sh
p=research/work-items/RE-001-node115-vaults-operand-content
python3 -B "$p/records/capture.py" work/reader-1 work/names-1 work/record-comparison
python3 -B "$p/current.py"
```

Compare the tables with the saved graph using the same checkout path length.
Changing the build directory can change Rust symbol hashes and source paths.
The original 272-function comparison, including its negative results, is unchanged.

Everything outside this section is about the 272 functions of registry `6f0264af00`.

## Findings

- #115 uses **serde_json 1.0.152** and **memchr 2.8.2**, not 1.0.154 and 2.8.3 or 2.8.4 as many harnesses do. The slice panic of `StrRead` is at
  `serde_json/src/read.rs:570:9` in #115 and in 1.0.152; 1.0.154 gives 597:9. With memchr 2.8.2 `peek_error` has 102 bytes and
  `error` 71 bytes as in #115; later versions give 207
  (also in [RE-002-node115-json-read-positions-link](../RE-002-node115-json-read-positions-link/)).
- The readers of `H160`, `H128`, `U256` and dates are those of the published crates (`primitive-types` with `impl-serde`, `chrono`). The harness
  had its own copies. [readers/](readers/) uses the crates.
- Two records are called `Ownership` and `UserState` in #115; the harnesses said `VaultOwnership` and `VaultUserState`. The names are read from
  #115. They do not follow from the build.
- The checked additions and subtractions of the vault logic are macro calls of `l1/src/qtys/mod.rs` (lines 833, 834, 835 and 847) and
  `l1/src/qtys/impl_ntl.rs` (lines 26 and 70), all in column 1: many functions share one `Location`. The harnesses had them in line.
  [logic/repair.py](logic/repair.py) moves them. **The line numbers are taken from #115**, so an equal line is no independent proof; that one
  function per type is shared by all callers is, because the bodies still match.

## Not equal, and why

- *Path or line differs* (88 operands): the source file is not known in full, so a panic stands on another line. The lines of
  `l1/src/vault/mod.rs` and `l1/src/sub_account.rs` were not fitted, since that would only copy numbers.
- *Own stand-in*: the panic reporter, the two account types, the error type, the initializer of the build mode static `0x64f01c0` and
  helpers that only have the signature. They match their windows because the window only calls them.
- *Same function by name*, *same generic by name*: other choices of inlining between crates. Those bodies are not shown to be equal here.

No build of this packet gives these 41 windows; their operands stay open: `0x401c770`, `0x408abc0`, `0x28bb8a0`, `0x44a8150`, `0x4d800c0`, `0x52962f0`, `0x4515ea0`, `0x276ee60`, `0x36cb410`, `0x5b065e0`, `0x28bb440`, `0x293f3c0`, `0x44a7c10`, `0x44fba00`, `0x4d7fdb0`, `0x4e0e070`, `0x22a79f0`, `0x4d43240`, `0x1f70680`, `0x2ed8660`, `0x2ed8c30`, `0x276ef80`, `0x36cb530`, `0x274c490`, `0x274c780`, `0x366af60`, `0x366b040`, `0x366bd60`, `0x366bfa0`, `0x44dbab0`, `0x44e5c60`, `0x4d6e720`, `0x4d6e850`, `0x274bfc0`, `0x274c270`, `0x1ec1710`, `0x1f368f0`, `0x3feb630`, `0x2248b10`, `0x413fd30`, `0x5b064c0`.

## The four windows with masked fields

| Window | Builds | Classes of the operands |
| --- | --- | --- |
| `0x1df1b70` | `monomorph` | equal 9, only the build path 2, same generic by name 1, same function by name 1, equal body, below it open 1, equal body, below it differs 1 |
| `0x22a79f0` | none | no build has this body 4 |
| `0x4515ea0` | none | no build has this body 4 |
| `0x4d43240` | none | no build has this body 4 |

## Seven windows of another packet

These had wrong record names. The repair belongs to `RE-001-node115-five-record-names`, which was finished but not landed when this was written.
They were not built for this packet; the table is what other builds happened to give, with the names they had.

| Window | Builds | Classes of the operands |
| --- | --- | --- |
| `0x17fdca0` | `user-state-reader` | equal 8, only the build path 1 |
| `0x2f81d60` | `user-state-reader` | equal 8, only the build path 1 |
| `0x47d4bf0` | `user-state-reader` | equal 8, only the build path 1 |
| `0x184e180` | `rmp-messages` | equal 7, equal body, below it differs 2, only the build path 1 |
| `0x2fd4b40` | `rmp-messages` | equal 7, equal body, below it differs 2, only the build path 1 |
| `0x48257c0` | `rmp-messages` | equal 7, equal body, below it differs 2, only the build path 1 |
| `0x2ed8c30` | none | no build has this body 15 |

## Harness

[builds/](builds/) holds the build kit. `steps.tsv` names one command per harness of the packets; `step.sh NAME` runs it without network,
`cap.py` pairs the compiled functions with the windows (whole body equal outside relocation fields; #115 is used only for this) and keeps what
they refer to, down to eight calls. `stdfix.py` adds the published body of every std function, `pack.py` picks the builds. rustc 1.95.0,
`x86_64-unknown-linux-gnu`. A window can have several builds; the line shows the first that is equal.

A callee is equal if its body is equal outside its own operands and these are equal as well, down to the end. Of std functions only the body and the
bodies they call are compared. Below a callee that is counted as equal there can be operands that are equal by name only.

## Evidence

- Change types: non-ui
- Test results: [offline.log](offline.log), `tests/test_vaults_operand_content_115.py`
- Proof of change: `counts.json` and `operands.tsv.gz` are computed again from `compiled.json.gz` and the ELF. Controls: address moved by one 843 tried, 0 still equal; byte of a callee 1,608 tried, 0 still equal; byte of a text or constant 1,063 tried, 0 still equal; jump table entry 126 tried, 0 still equal; line of a Location 412 tried, 0 still equal; text behind a pointer 272 tried, 0 still equal.
- Runtime logs: [offline.log](offline.log). Static comparison only. The node was not run.

```sh
python3 -B research/work-items/RE-001-node115-vaults-operand-content/content.py
python3 -B research/work-items/RE-001-node115-vaults-operand-content/current.py
```

## Limits

- `compiled.json.gz` keeps bodies as hashes. The check does not compile; a new build needs `builds/`.
- 2,629 operands of the 272 functions are neither equal by content nor by name. The registry rows are not changed by this packet, and no gate is changed.
- Names of functions in #115 come from the registry. "Same by name" is as good as that name.
- The row of `0x1df1b70` stands in the registry's main file, which this packet cannot edit.
