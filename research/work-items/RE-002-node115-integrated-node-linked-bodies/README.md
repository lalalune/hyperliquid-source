# RE-002: how many function bodies of the linked `hl-node` occur in node #115?

- Component: all; release requirements RR-01 and RR-06 of #3929.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source: `src/hl-node` at commit `f6cb654a5`.
- Claim status: observation. No gate changes and no byte windows; [32 were registered separately](../RE-002-node115-integrated-node-windows/README.md).

The byte registry compares functions that packets build in small separate crates. It does not say whether the
one executable we would deliver contains those functions. This packet measures that executable.

## Result

Few of them are there. Of the 1,451 first-party functions in the linked release build, 19 have the bytes of some
#115 function outside address operands. For 4 of these, the functions, imports and constants they refer to
correspond as well.

| First-party code in `hl-node` | Release profile | Same source, ThinLTO |
| --- | ---: | ---: |
| Functions | 1,451 | 1,325 |
| Bytes | 1,179,928 | 1,204,124 |
| Equal outside address operands | 19 (5,836 B) | 29 (7,508 B) |
| ... and references correspond | 4 (2,403 B) | 8 (2,608 B) |

ThinLTO is the closer setting to #115, but it adds only small formatting methods (`Debug`, `Write`). These are
the four functions of the release build:

| #115 address | Bytes | Function |
| --- | ---: | --- |
| `0x4200a50` | 825 | `action_dispatch::checks::keys::address` |
| `0x5473200` | 810 | field visitor of `node_runtime::gossip_config::file::GossipConfigFile`, `visit_bytes` |
| `0x15ed960` | 545 | `node115_base::cadence::duration_from_seconds` |
| `0x21d3670` | 223 | field visitor of `hl_node::info_request::FileSnapshot`, `visit_str` |

Library code does better, as it should: in the release build 1,427 of 4,149 Rust library functions and 60 of 61
native ones (mostly libsecp256k1) are equal outside address operands. With references, it is 261 and 52.

**Correction.** The first version of this packet reported 6 functions in the release build. It did not look at
constants. `ChainDisplay::fmt` (`0x5aabaf0`) and `InfoRequestKind::as_wire_name` (`0x2e768f0`) have the code of a
#115 function but print the names of another enum, so they are no longer counted.

## What it means

- The registered first-party windows (12,103 addresses in this run) are evidence about the packet builds. They must not
  be read as the state of the integrated node.
- Most integrated code is a model of #115 behavior with its own function boundaries and types. Tests can support
  the `behavior` gate for such code. It cannot support `identity`.
- `identity` needs the matching packet sources to replace the models in the crates that `hl-node` links, with the
  same callers. This script shows whether such a change worked.

The count of registered addresses reached is in `records.json`, but it is not a measure of progress. One short
body can equal hundreds of #115 functions: 114-byte `deserialize` wrappers alone equal 982.

## Method

[linked_bodies.py](linked_bodies.py) reads every FDE of both files and compares functions of equal length.

1. *Equal outside address operands*: all bytes agree except RIP-relative displacements and the targets of direct
   calls and jumps that leave the function.
2. *References correspond*: each masked operand is resolved in both files. Functions must be a surviving pair
   themselves, imports must have the same name, and data must be in the same section. A `.rodata` operand must
   also start with the same four bytes or, for a jump table, lead to the same places in the function. Pairs that
   fail are removed until nothing changes, so one different callee also removes its callers.

Symbols of the rebuilt file decide what is first-party: functions of first-party modules, trait methods of
first-party types, and first-party traits implemented for library types. Drop glue and library generics count as
library code even if first-party code asked for them.

Limits: constants are compared only at their start, and vtables and writable data not at all, so the second row is
still weaker than identity. A string shorter than four bytes can fail because of what the linker put after it. A function inlined in one file and not in the other is not found. Equal bytes do not prove that the
source names describe the #115 function. The 5,661 functions cover `.text` of the rebuilt file that has an FDE.

## Controls

- The rebuilt executable compared with itself: all 5,661 functions are found, none lost.
- The test changes one recorded body byte, one target address and one total. Each change is rejected.
- `thin-lto` shows that the low count is not caused by the release profile. One codegen unit with ThinLTO or fat
  LTO gave fewer first-party matches still (not recorded).

## Reproduce

```sh
export CARGO_HOME=$(mktemp -d)
CARGO_TARGET_DIR=$PWD/work/rel cargo +1.95.0 build --manifest-path src/hl-node/Cargo.toml --offline --locked --release
CARGO_PROFILE_RELEASE_LTO=thin CARGO_TARGET_DIR=$PWD/work/thin \
  cargo +1.95.0 build --manifest-path src/hl-node/Cargo.toml --offline --locked --release
p=research/work-items/RE-002-node115-integrated-node-linked-bodies
python3 $p/linked_bodies.py                          # replay the recorded first-party matches
python3 $p/linked_bodies.py --self-match work/rel/release/hl-node
python3 $p/linked_bodies.py --run release=work/rel/release/hl-node thin-lto=work/thin/release/hl-node
python3 -m unittest tests.test_integrated_node_linked_bodies_115
```

The replay needs only Python; `--run` also needs Capstone (5.0.7 here). Executable hashes depend on the checkout
path, because panic locations contain it. Nothing here runs the captured node.

Next: link the packet source of one matched function family into its component crate and repeat the measurement.
