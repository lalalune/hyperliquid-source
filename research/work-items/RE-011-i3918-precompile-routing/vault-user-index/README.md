# RE-011 #3918 • User index inside the 0x0802 timestamp call

Component evm, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a9e7d87cc486760c1cf26b5536358b9b04bf2fc2 selected the outer
vault only. The inner user lookup has a different stride and code shape.

## Reproduce

From repository root with cached Cargo dependencies and versions in offline.log

~~~sh
q=research/work-items/RE-011-i3918-precompile-routing/vault-user-index
bash "$q/replay.sh" >work/user.log && diff -u "$q/offline.log" work/user.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui
Proof of change: src/evm/src/address_reads/vault_user_index.rs exported in address_reads.rs matches the complete helper called at ELF VA 0x44aceb2.
Test results: src/evm/tests/vault_user_index.rs verifies 13225 sorted-key hit and insertion positions per profile across 23 head positions including empty and split storage.
Runtime logs: offline.log records offline tests, complete disassembly and static comparisons only.

At 0x44aceab the caller passes payload+80 and the saved user address.
AL bit zero must be clear and RDX below length. Adding head and
subtracting capacity once on wrap gives the physical index. Scaling
by nine and eight then adding 24 selects a 48-byte value. The helper
compares 20 bytes. VecDeque and Result are inferred from the ABI,
split search and compiler result. Text file offset equals VA minus 4096.

## Implementation and comparison

Two standalone rustc -O object builds agree. The complete FDE
[0x45578e0,0x4557acc) matches 472/492 raw bytes. Four indirect calls
and the RBP load at 0x455799a feeding 0x45579ce account for all
differences. Applying memcmp GOTPCREL S-4-P with slot 0x64dfb50
at decimal offsets 68,189,281,400,445 yields 492/492 without masks.
Each single low-bit mutation across 492 positions fails equality.
Object and target hashes and all raw differences are in offline.log.

## Results and limitations

Controller candidate for the user search FDE if still unregistered.
Check cross-component attribution with vaults, whose registered parent
is node115-i3925-b1-vaults-44acdc0. No gate or new coverage claimed.
Dynamic libc, final linkage, tree selection and timestamp arithmetic
remain outside this result. Next connect the nested tree and deque hits.
Shared checks on base failed on exchange perp_trade_limits.rs digest
and catalogue comparison evidence pinning. Neither file is modified.
