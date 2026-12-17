# Selected vault-weight writeback

For node #115 at ELF VA `0x44ad9e0`, use `WeightChange::prepare_with_lookups`
with stable owner fields and child keys in native iteration order. Supply
amount and overflow callbacks. On normal return, call `write_back` on the
post-lookup map. The original inputs drive the snapshot even when the
lookup aggregate saturates. Occupied value tails survive writeback.

`WeightChange::prepare` leaves lookups to the caller.
`continuation_after_normal_prepass` retains its checked overflow stop.
Native tree traversal, helper internals and allocation failures remain
outside this logical model. See the returning-total and amount-prepass
packets under `research/work-items/RE-001-node115-vault-weight-update`.
