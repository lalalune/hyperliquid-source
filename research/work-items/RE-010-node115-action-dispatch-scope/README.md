# RE-010: which functions make up action dispatch in node #115

- Component: `action-dispatch`. Issue: #3924.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for calls, extents, source Locations and tag decodes; inference for ownership. This narrows the
  function count. No gate changes and `total_function_windows` stays null.

## Question

The identity gate needs a fixed list of functions. How far does the target itself determine that list?

## Result

| Part of the list | Size at the snapshot |
| --- | --- |
| Routers, wrappers, handlers and admission helpers (`entry`) | 556 functions, 729,169 bytes |
| Group and key selector routers with the functions they call (`group`) | 98 functions, 34,407 bytes |
| Of these two, not registered as a library or another component | 628 functions, 746,199 bytes |
| Of those, with an equal-extent registered comparison | 461 functions, 470,443 bytes |
| Called only from the two parts above (`private`) | 326 functions, 450,982 bytes |
| Of `private`, unregistered and naming another component in a source Location | 90 functions, 278,295 bytes |
| Of `private`, unregistered and without such a Location: owner open | 125 functions, 111,877 bytes |
| Callers of the three outer routers, listed but not counted as dispatch (`caller`) | 9 functions, 44,608 bytes |
| Other windows registered for this component (`registered`) | 82 functions, 65,483 bytes |
| Of those, with no direct caller in the first two parts | 61 functions, 51,929 bytes |

The third row is what the target ties to dispatch. It is not the denominator: the open owners have to be decided one by one,
and 31 functions in it reference a Location of another component, which inlining can cause.

### Address proximity is a poor guide

[leads.tsv](leads.tsv) holds the 405 functions that were allocated to this component because a compared neighbour belongs to it.
Of these, 136 functions, 265,699 bytes are in `entry`, `group` or `private`. The other 269 functions, 404,439 bytes are not: they carry another component's
Location, are called from outside the list, or have no direct caller. A deeper callee of a handler also counts as called from outside.

### Functions that decode the action tag

An `Action` keeps its tag in a niche: the index is the first word minus 0x86, or 0x14 when that borrows. Searching all unwind ranges
for that decode finds 72 functions ([action-switches.tsv](action-switches.tsv)); 43 have no registered owner. They include all six
action routers, the three group routers and the three key selector routers. The scan is how `0x4e0fd10` and `0x4e10080` were recognised
as the other two copies of the key selector router `0x2bdb5b0`. `0x2d3cc30`, `0x5921480` and `0x5921e20` are outside this
list, yet decode the tag and call a group router.

### Check against the owner packet

[RE-001-node115-function-owners](../RE-001-node115-function-owners/README.md) was made separately and infers an owner for each function.
Both packets read the same registry, so this is a comparison and not independent proof.

- It files the `cvalidator` handlers `0x560fa10` and `0x560ff80` under `exchange`, because their only first-party Location is in
  `l1/src/exchange/impl_user.rs`. The central copy `0x2c77640` has the same Location and was already registered there. After this
  snapshot both windows (2,786 bytes) were moved to `exchange`, so `scope.tsv` still shows the older owner.
- 44 of the 125 open `private` functions (31,738 bytes) are leads for `action-dispatch` there, by their callers alone. 12 are unknown.

## Method and controls

[scope.py](scope.py) takes the entries from the [entry inventory](../RE-010-node115-action-entry-inventory/README.md) and the reference
graph from [component ownership](../RE-001-node115-fde-component-ownership/README.md). A callee of a selector router counts as `group` when
it has at most 20 callers. The check rebuilds every target column and all list memberships. The tests require a failure for a missing
function in each part, changed facts, a missing switch and a changed count.

## Limits

- The `owner` and `compared` columns are a registry snapshot. They are not compared with later registries.
- Only direct calls, GOT calls and address-taken functions count as callers.
- The tag scan needs both constants within 48 bytes. A function that tests one variant without computing the index is not found.
- `private` stops one call below the list.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-action-dispatch-scope/scope.py
python3 -m unittest tests.test_action_dispatch_scope_115
```

Needs Capstone 5. The output is in [offline.log](offline.log).

## Next

Decide the owner of the open `private` functions, largest shapes first, and of the registered windows without a dispatch caller.
