# RE-008-i3928: byte-identity attempt on the #115 jailing action 0x3c3c260 (near miss)

- Component: `staking`; issue #3928. The identity gate stays false. No window is registered.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
  The node is disassembled, never run.
- Claim status: observation for the instruction comparison and the call sequence; inference for names, types and the
  source form. Names in [probe.rs](probe.rs) are descriptive. The source is independently authored (MIT).
- Scope: `0x3c3c260..0x3c3cfb1`, 3,409 bytes, 739 instructions, one complete FDE. Callees are stubs or library code
  and are not claimed.

## Result

rustc 1.95.0 compiles [probe.rs](probe.rs) with [base/l1_map.rs](base/l1_map.rs) to 3,405 bytes, 738 instructions.

| Comparison with the node | Result |
| --- | --- |
| Instructions equal (branch, call and rip-relative operands removed) | 655 of 739 |
| Same, registers and stack slot numbers blanked | 730 of 739 |
| Frame size | equal, `0x128` |
| Calls | 46 in both, same order, same kind (direct or through a slot); 29 symbols, one destination each |

All 9 unmatched target instructions are register allocation or padding:

- The chain byte is stored to its stack slot after the call at `0x3c3c626`; the build stores it before the
  call at `0x3c3c5ab`.
- In the tree search at `0x3c3c664` the node keeps the address of `target` in `r13` and the tree node in the slot
  `0x88(%rsp)`. The build keeps the tree node in a register and forms the address on every step.
- The node keeps the constant `i64::MIN` in `rbp` from `0x3c3c76c` through the tail and loads it again after the sort
  (`0x3c3cf38`). The build loads it where it is used.
- The node keeps the state pointer in `r14` through the median loop; the build loads it again.
- One alignment nop at `0x3c3cb7b` has another length, and one `jmp` between landing pads (`0x3c3cf7f`) is absent.

## Behaviour (inference from the equal code)

- **Unjail.** A signer in the disabled map is refused (`0x99`). A signer that is not jailed: nothing happens. Otherwise,
  unless the signer belongs to the protected set of the chain, a jail time later than now is refused (`0xa0`, with the
  time), and so is a previous manual unjail less than 300 seconds ago (`0x9f`). Then the unjail time is recorded and the
  signer leaves the jailed set. For a protected signer the checks and the record are skipped; it only leaves the set.
- **Self jail.** Calls the jail function `0x3c35a10` with no end time.
- **Vote.** Ignored when no active record has the target as its signer (the disabled map is searched then, and the result
  is not used), when the round has no stake weights, or when the
  target is protected. The vote goes to the tracker (`0x368fa30`). When that reports a quorum, the votes are taken
  (`0x3676a30`), joined with the stake weights and sorted by time. The jail time is the first one at which twice the
  running weight reaches the total. The sums saturate.

## What the variants show

About 4,200 builds of different source forms and unit counts were compared. The ones that changed the result:

| Source or build choice | Effect |
| --- | --- |
| ring and tree `Iter::next` of the map without `#[inline]` | the search over the records is not peeled, as in the node |
| early `return Ok(())` when the signer is not jailed | places the exit blocks and the result pointer (`r15`) as in the node |
| early returns after the protected test and after `add` | lets the two exits share one drop of the weights |
| more than one codegen unit | keeps the constant arguments of `insertion_sort_shift_left` (`0x3c3cf13`) |
| `L1Map::entry` visible as reading its key only | the key is passed by address; removes 6 extra instructions and gives frame `0x128` |

The last one is a build device: the probe calls a stub that takes `&Address`. The library function takes the key by value,
and gives the same code only when it is compiled in the unit of the caller. In that layout `Iter::next` came along and the
loop was peeled again, so the unit split of the node is not reproduced. An inline median loop with `let mut m = None`
instead of the function `median_until` gives the chain store and `r14` of the node, but then the order of the two weight
drops differs (722 of 739). No tried form gives both.

## Reproduce

```sh
python3 -B research/work-items/RE-008-i3928-jailing-action-identity-attempt/verify.py          # rustc 1.95.0, llvm-objdump
python3 -B research/work-items/RE-008-i3928-jailing-action-identity-attempt/verify.py --static # target side only
python3 -B research/work-items/RE-008-i3928-jailing-action-identity-attempt/verify.py -v       # call destinations and differences
```

Raw output: [offline.log](offline.log). Numbers and the call list: [records.json](records.json). Test:
`tests/test_staking_i3928_jailing_attempt_115.py`.

## Retry without the stub (2026-12-25)

A bounded retry built the probe as in the [reward and lifecycle packet](../RE-008-i3928-reward-lifecycle-identity-attempt/README.md):
ThinLTO, position-independent rlibs, `L1Map::entry` called directly by the action, `Iter::next` without an inline
attribute. 96 configurations (four map variants, two median forms, 1 to 16 units, import limits 30 to 100), 16 of them with the stub. The best has
749 instructions, 695 of 739 equal with registers and slots blanked, 46 calls, frame `0x118`. That is further away than the recorded
build with the stub (730). The recorded numbers of this packet did not change.

## The real body of the jail function (2026-12-25)

The recorded probe was built with the source of `0x3c35a10` from [batch 15](../RE-008-node115-staking-identity-batch-15/README.md) in
place of the stub `jail`: signer by value or by reference, tree entry direct or through the stub, with and without `#[inline(never)]`,
4 units and no unit option (16 builds). The best has 773 instructions, 48 calls and 701 of 739 equal with registers and slots blanked,
against 730 for the recorded build with the stub. Without a unit option the recorded probe itself falls to 691. So neither the stub nor
leaving out the unit count explains the last 9 instructions.

## Next step

None in this packet. [Another packet](../RE-008-node115-staking-jailing-identity/README.md) has since matched `0x3c3c260` at its full extent,
from a source with other codegen units. This one stays as a record of what did not work.
