# node115-fee-history-reward

Bounded, independently authored `no_std + alloc` arithmetic for constructing
fee-history reward rows and selecting from caller-ordered rows. `block_rewards`
composes them for one block with ascending reward order and the native total
(last receipt cumulative gas). This is not an RPC implementation, native ABI or
complete fee-history model.

See `research/work-items/RE-011-node115-fee-history-reward-source/README.md`
for pinned target evidence, earlier work, reproduction and limits, and
`research/work-items/RE-011-node115-fee-history-reward-emulation/README.md` for
the interpreted #115 vectors that `tests/native_emulation.rs` checks.
