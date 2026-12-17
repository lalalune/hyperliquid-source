# RE-010: wrapper and handler of every action in node #115

- Component: `action-dispatch`. Issue: #3929.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for calls and extents; inference where a handler is inlined. No gate changes.

## Question

The December 11 review rated `mapped` only partially supported, partly because the handlers behind the 92 entry
wrappers were not listed. Which functions implement each action's entry?

## Result

The dispatch code is compiled three times, apparently for different state types. Each copy has an outer router, 92 wrappers, an inner
router (used for multi-signature actions) and 90 handlers. Indices 62 and 91 share a handler, and index 0 has none.

| Copy | Outer router | Inner router | Functions | Bytes | Wrapper calls the handler | Wrapper shares a callee with it |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| central | `0x2bda7c0` | `0x2bdbaa0` | 191 | 206,948 | 57 | 33 |
| timed | `0x54a3a00` | `0x55f99b0` | 191 | 288,244 | 60 | 30 |
| recording | `0x54a2f90` | `0x55faa80` | 191 | 289,429 | 60 | 30 |

[entries.tsv](entries.tsv) gives the wrapper and handler for each action and copy. The function totals also include the
direct callers of the outer router and the functions that all 92 wrappers of a copy call.

- The [recorded closure](../RE-010-node115-action-dispatch-closure/README.md) lists 105 functions (138,081 bytes) and calls
  itself complete. The three copies have 565 functions (773,777 bytes); 462 of them (636,694 bytes) are not in that list.
  It has the central copy's wrappers but not its handlers, only the inner router of the timed copy, and nothing of the
  recording copy. Its text now says so.
- No wrapper calls the handler of another action or of another copy. The two sides come from different routers, so
  this supports the pairing.
- Where a wrapper does not call the handler, both call another function that has at most 20 callers. The likely
  reason is that the handler is inlined in the wrapper. For index 75, `send_to_evm_with_data`, there is no such function and the
  relation is open.
- On 2026-12-17, 170 of the 462 functions had a registered byte comparison (65,336 bytes). The other 292 (571,358 bytes)
  had none. `--registry` prints the current count.

## Method and controls

[inventory.py](inventory.py) finds each router's 92-entry jump table and follows every arm to the first function that is
not called by all three routers. For the central, direct and timed switches, all 276 arms must equal the table in
[dispatch switches](../RE-010-node115-dispatch-switches/README.md), which was derived separately. The
[second timed router](../RE-010-node115-timed-router-second-instance/README.md) packet first showed that the recording copy
is the same router for another state layout; the test checks the nine handler pairs it names. The test also requires
a failure for a changed handler address and for altered pairing or wrapper counts.

## Limits

- Action names come from the switch packet and are inferred there.
- The list stops at the handler. Functions that handlers call are not listed, so this is not the component's full
  function count, and `total_function_windows` stays null.
- A handler is the entry point of an action. Its logic may belong to another component, such as staking or bridge.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-action-entry-inventory/inventory.py --registry
python3 -m unittest tests.test_action_entry_inventory_115
```

Needs Capstone 5. Output is in [offline.log](offline.log).

## Next

Match the largest unregistered handlers, or extend the list one call level below them.
