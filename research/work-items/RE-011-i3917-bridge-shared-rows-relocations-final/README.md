# RE-011 #3917: relocation fields of bridge functions registered under another owner

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. The method and its rules are in `RE-001-node115-relocation-engine/README.md`; `rebuild.py` calls that engine.

## Question

`RE-011-i3917-bridge-binary-inventory` counts functions as bridge that main registers under another owner or as library code.
`RE-011-i3917-bridge-relocations-final` did not touch them. Where do their open relocation fields go, and is the compiled source the one
that #115 has there?

`rows.txt` lists the 50 rows with the owner they have on main: 12 foundation and 4 bridge rows tagged as library code, 11 foundation, 11
l1-shared, 8 exchange and 4 consensus. **No owner and no tag is changed.** The 16 rows under action-wire are left to the action-wire
packets, which already hold them.

## Result

| | |
| --- | ---: |
| windows, bytes | 50, 147,091 |
| raw-equal windows after | 44 |
| fields filled, of 2,122 | 2,109 |
| **predicted without reading the field, all confirmed** | **75** |
| **only read from #115** | **2,034** |
| of these, supported by nothing but their type | **1,774** |
| left open: the compiled type is a stand-in with another name | 13 |

Nearly all destinations are read from #115 and not rebuilt, under the owner's decision of 2026-12-17. Each was decoded from its
instruction and is valid for its type. No byte outside a relocation field changed. Of the read fields 225 also agree with a constant
in the evidence, 6 with a constant of another library release and 29 with a table.

## Six windows compiled from a type with another name

The engine refuted nothing. That does not show that a source is right, so `texts.py` asks whether each text of known length that an
operand reaches in #115 occurs in the Rust source compiled for that window. Six windows fail:

| window | operands | #115 reads | compiled type |
| --- | --- | --- | --- |
| 0x208da10, 0x3a346d0 | +1512, +1679 | `struct BridgeValidatorSet with 2 elements` | `ValidatorSet` in `RE-002-node115-deps-wave-content` |
| 0x20d0090, 0x3a8a1f0, 0x571d250 | +287, +1997 | the same | the same |
| 0x47daad0 | +41, +229, +301 | `struct UserAndNonce with 2 elements`; +301 is the table of the type | `BuilderShare` in `RE-002-node115-harness-rematch-03` |

The code is the same because the types have the same layout and field order. The compiled object holds another text, so these 13 fields
stay open (`contradicted.json`). The other fields of the six windows are filled. To close them the harness needs the right type name
and a new build.

## The same check on the first packet

`texts.py` was also run on the 235 windows of `RE-011-i3917-bridge-relocations-final`. One text is not in the source: the panic of 0x34affe0
about `hard_quorum_policy::NoVoter`, which rustc writes itself for the type `NoVoter` in the probe. The check cannot see the three `wei`
rows named there, because `wei` occurs elsewhere in the same source.

A search of the earlier evidence for stated differences found one more in that packet. 0x2c3edb0 and its copy 0x559e320 (withdraw3, 1,498
bytes) load a panic Location at +902. #115 has `l1/src/qtys/impl_ntl.rs` 6:1 at 0x644d780. The harness of `RE-001-i3925-vaults-withdraw3`
has its own path there and stand-in callees. Both rows are filled and raw-equal, but their Location content and callees are **not** rebuilt.

## Limits

- `texts.py` is a loose test. It finds a type or field with another name, not a right name in the wrong place. 11 of the 50 windows
  reach no text of known length. Vendored crates are not searched.
- "Nothing else" means that no name, constant, table or equal body supports the destination beyond its type.
- Callee bodies, data objects and unwind records are not compared here, and no gate is changed.

## Reproduce

```sh
P=research/work-items/RE-011-i3917-bridge-shared-rows-relocations-final
python3 $P/rebuild.py --check
python3 $P/rebuild.py --self-test
python3 $P/texts.py $P research/work-items/RE-011-i3917-bridge-relocations-final
python3 -m unittest tests.test_bridge_shared_rows_relocations_final_115
```
