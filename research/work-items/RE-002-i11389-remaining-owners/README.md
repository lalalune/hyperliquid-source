# RE-002-i11389-remaining-owners: owner evidence for the 550 functions left on the vendored-crates lead list

Refs 11389. No windows are registered or changed by this packet.

## What was measured

remaining.tsv is the output of part-todo.py for /home/user/parts/vendored-crates-lead.tsv at main 7989384408:
550 of the 7,085 allocated functions (1,185,816 bytes) are still uncompared. The allocation is by address proximity.
owners.py reads only artifacts/node/115/hl-node, the registry shards and RE-001-node115-function-owners/owners.tsv.gz,
and writes owners.tsv with, per function:

- crate_locations: crates named by panic Locations (paths containing /z_vendor/; pointers resolved through R_X86_64_RELATIVE);
- first_party_locations: Location paths starting l1/, base/ or node/;
- direct_callers and caller_owners: E8/E9 rel32 sites into the start, with the component of the registered window that holds
  each site (or uncompared:<owners.tsv owner>);
- data_refs (RELATIVE addends equal to the start, i.e. vtable and fn-pointer slots) and lea_refs (RIP-relative LEA to the start).

Observed classes (offline.log has the command and the full output):

| class | functions | bytes |
| --- | ---: | ---: |
| crate-location (crate Locations only) | 234 | 634,452 |
| callers-only (no Location, at least one direct caller) | 225 | 293,815 |
| first-party-location (l1/base/node Locations only) | 54 | 162,030 |
| mixed-location | 8 | 37,781 |
| address-taken-only (no Location, no direct call; vtable/fn-pointer or LEA) | 29 | 57,738 |

## Inferences (not proven by this packet)

- The 54 first-party-location functions (162,030 B) are most likely not dependency code: they are first-party functions or
  first-party closures inlined into a generic. Most common Location files: l1/src/qtys/mod.rs (19), dex_registry/clearinghouses.rs (9),
  spot_meta.rs (7), qtys/impl_wei.rs (7), base/src/l1_map/entry.rs (7). They should be compared and registered under the component
  that owns the Location file, not under vendored-crates, even though they sit on vendored part lists.
- crate-location rows with a serde_json or rmp-serde Location (60 + 58 functions, 372,761 B) are serde monomorphizations; the
  type they decode or encode decides the owner (the two largest, 0x3efb050 and 0x1d7f620, about 77 KB each, have one caller
  each, inside exchange windows).
- callers-only rows take the owner of their callers as a lead only.

## Unknowns

- No type was recovered here; the owner of a serde monomorphization needs its type.
- caller_owners depends on the registry at the time of the run; --check compares every other column.

## Reproduce

    python3 -B owners.py --check
    sha256sum -c MANIFEST.sha256
