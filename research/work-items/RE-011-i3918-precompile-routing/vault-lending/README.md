# RE-011 #3918 | Lending user lookup for vault valuation

Component evm. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base and reference tree 72bc943f710f1d563ab070f315cf73abeda27276.

## Reproduce

From the repository root with cached dependencies on Linux x86-64

~~~sh
q=research/work-items/RE-011-i3918-precompile-routing/vault-lending
bash "$q/replay.sh" >work/lending.log && diff -u "$q/offline.log" work/lending.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui
Proof of change: before.log records cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --test vault_lending on the base with the initial test (method then named from_books). src/evm/src/address_reads/vault_lending.rs now selects the lending user and passes only the selected value to a nested storage resolver.
Test results: 256 last-byte queries against five known addresses in both a wrapped deque and a two-level tree. Full 56-byte values compared including internal hits. A hit contributes 101 with spot 199, a miss keeps spot and skips resolution. Controls cover resolver failure, truncated nodes, oversized count, missing edge and traversal budget. Initial invalid-count fixture overran its own key array, corrected by writing just the count.
Runtime logs: offline.log records dev and release tests, hashes, tool versions, relocations and complete lookup FDE disassembly. Only offline Rust ran.

ELF VAs, .text file offset VA minus 4096. The call at 0x44a95da
resolves via 0x64e6498 to 0x369a210. The collection at +0x88
uses the signed minimum tag for a tree. Count at +0x34e and
20-byte memcmp keys at +0x270 determine the slot. The value
cursor starts at -48 and advances by 56 before equality, giving
+8 for slot zero. Edges start at +0x350. The deque branch
calls 0x4555250 and reconstructs a wrapped index at 0x369a318.
The address begins the 80-byte row and the value starts at +24.

On miss 0x369a35e selects 0x64fb8b0. The normal initialization
path uses the shared +32 callback in ../vault-valuation/offline.log.
Vtable 0x6468ce8 selects 0x36ccbc0, which invokes the cell word
at 0x36ccbe2. Its relocation resolves to 0x3714110, clearing
the position deque length at +24. At 0x44a95e3 the caller reads
the resulting collection, skipping the reserve quote on a miss.

## Limits

Valid sorted snapshots required. Logical deque search substitutes
for native physical slice selection. Node IDs and nested position
storage are supplied offline. Resolution precedes arithmetic here,
so malformed snapshot errors have local ordering. Lazy failure,
native pointer identity and compiled comparison remain open.
No masks, registration or gate. Next connect the selected 56-byte
header to its nested position backing storage.
