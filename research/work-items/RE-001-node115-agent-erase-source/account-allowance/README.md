# RE-010 #3914 · Account lookup through the named approval allowance

l1-shared, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d749a7372ec2b9b79e1612ec4778349f1eea39e8.

## Reproduce

From repository root run
`bash research/work-items/RE-001-node115-agent-erase-source/account-allowance/replay.sh`
and compare stdout to offline.log. The raw-approval replay runs first.
See work/account-history.log for that run, including current source
digests which supersede historical hashes in the earlier logs.
Cargo uses the existing lockfile offline with Rust 1.95.0. The probe
links release rlibs. No node execution, live data or network.

## Linked evidence and reconstruction

Previously Rust required a collision flag and supplied membership or
aggregate amount. src/node115-agent-erase-state/approval/accounts.rs
now takes ordered DEX then spot rows and parent/child pairs. Account
existence blocks a nonzero key even at zero volume. Approval checks
run before any volume fold. Only the named nonzero path needs a bonus.

See offline.log for selected linked VAs, instructions, FDEs, slots and
mode data. At 0x46f3fc0 the signed table at 0x7d92d4 selects initialized
roots for modes 1,2,3 at 0x64fdb50, 0x64fdb70 and 0x64fdb30. The first
member is assembled from immediate data at initializer +0x53, +0x2a
and +0x3b (8,8,4 bytes). Three more addresses per set come from
0x7db85a, 0x7db896 and 0x7db81e respectively. These sets select a
fixed bonus of ten, distinct from the writer's append exceptions.

0x2c75f2f and 0x2c75f4f fold owner then children. 0x2a8ae60 adds both
lanes independently at DEX offsets +0x50/+0x58 and spot +0x40/+0x48.
The DEX stride is 0x510. Carry branches reach the overflow hook via
0x64e4ea8 and saturate. 0x294bd20 folds RAX only across 0x40-byte
child entries. R9 carries the bonus into 0x3be7200.

## Differential results

matrix.py extends the earlier detached static instruction interpreter
with two singleton DEX maps and one spot row before entering 0x2c05c70.
Its sixteen raw records include an isolated second-lane overflow and
two carries per lane. check.py also feeds account rows derived from
the inputs of RE-010-node115-agent-approval. It discards the prior
collision and allowance arguments. The 407 entry rows compare rejection
and unchanged state, named bonuses or primary/removal hook bypass.
The 167 write rows compare full decoded post-state, code and cap.
The earlier replay separately checks labels and deadlines. Across
these and the 16 new records all 171 named bonuses and observable hook
counts agree. Write traces do not export hooks and use nonoverflowing
fixtures. Changed mode, missing rows and two second-lane substitutions
diverge. The sibling source manifests were refreshed after replay.

The Rust input assumes unique keys per map and initialized mode sets.
No physical lookup, lazy initialization, callback payloads, allocation
or logging equivalence. No codegen comparison, masks, registration or
gate request. Next trace the consumer of pending reverse bindings.
