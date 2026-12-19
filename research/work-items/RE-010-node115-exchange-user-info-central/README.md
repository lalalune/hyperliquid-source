# RE-010 #3924: exchange user-info lookup, central-layout copies 0x55e8c30 and 0x55fea90 (node #115)

- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static only.
- Component: exchange. Found by the action-dispatch lead (#3924) while reviewing the owner of the +0x14d8 copies.

## Result

0x55e8c30 and 0x55fea90 are complete 117-byte FDEs. Each equals one rustc 1.95.0 body outside its 5 relocation fields
(0 non-relocation differences, 101 / 117 B raw-equal each, 234 B in all). Every relocation field reaches the same destination
as in the registered +0x14d8 copies 0x55e8cb0 / 0x55feb10: IndexMap::get 0x4ef4480, the DEFAULT GOT slot 0x64e71a8, the
Once closure vtable 0x64aa698, the Location 0x64aa6c0 and the Once::call GOT slot 0x64df9f0. Both are newly registered.

## Observations

- The code is that of [RE-010-i3924-exchange-user-info](../RE-010-i3924-exchange-user-info/README.md) with the users
  offset 0x968 instead of 0x14d8. 0x14d8 - 0x968 = 0xb70, the shift seen between the central and the recording layouts
  in other action-dispatch packets. Other packets read the users table of the central exchange at +0x968
  (for example RE-010-node115-gated-transfer-handler, RE-010-i11358-sub-accounts).
- Callers (direct calls in .text): 0x55e8c30 from 0x547e210, 0x57c9f60, 0x57ca550; 0x55fea90 from 0x547d910. The +0x14d8
  copies are called from the parallel functions 0x547ddf0, 0x57caa40, 0x57caf30 and 0x547d430. 0x547ddf0 and 0x547d430
  are called only from 0x5af0760 / 0x5af1060, the spot clearinghouse planner (owners table: risk, Location
  l1/src/spot_clearinghouse/cl_trait.rs). None of the eight callers is reached from the dispatch routers in
  [RE-010-node115-action-entry-inventory](../RE-010-node115-action-entry-inventory/README.md).

## Inferences

- The function is an accessor on the exchange state, ex.users.get(user).unwrap_or(&*DEFAULT), compiled for two receiver
  layouts. The owner is the type that holds the users map, so the four copies are registered as exchange. The +0x14d8
  copies were registered as action-dispatch; this change moves them.

## Unknowns

- Which source method and file define the accessor. The two identical copies per layout may be two methods or two codegen
  units. The map type in the source is a stand-in (its get is a relocation field).

## Reproduce

    python3 research/work-items/RE-010-node115-exchange-user-info-central/verify.py           # replay + destinations
    python3 research/work-items/RE-010-node115-exchange-user-info-central/verify.py --build   # rustc 1.95.0 rebuild
    python3 -m unittest tests/test_exchange_user_info_central_115.py

[offline.log](offline.log) holds the build, comparison and destination output.
