# Node 115 journaled SSTORE path

Owned Rust source for the complete node #115 SSTORE path: handler, host store,
cold storage load with its access-list check, the eth_call cache database and
folding state reads behind a storage miss, and the journal undo of the entries
the path writes; and for the SLOAD handlers that share its loaders. Unlike
`node115-sstore-warm`, slots may be missing or cold. It also holds the static
price of every opcode by spec byte and the two dispatch loops that charge it
before calling the handler ([dispatch packet](../../research/work-items/RE-011-node115-dispatch-static-gas/README.md)),
the undo of the account journal tags 0, 1, 3, 4, 5, 6, 7 and 11
([undo packet](../../research/work-items/RE-011-node115-undo-account-arms/README.md)),
the result tags of the state reads behind the folding reads
([state-read packet](../../research/work-items/RE-011-node115-state-read-tags/README.md)),
and the code read by hash with its default-code fold and code-object
preparation ([code-read packet](../../research/work-items/RE-011-node115-code-read-tags/README.md)).

See [the evidence packet](../../research/work-items/RE-011-node115-sstore-journaled-db/README.md)
for addresses, the target-validated vectors, exclusions and reproducible
checks. This is a scoped contribution to #3918, not a complete EVM or provider.
