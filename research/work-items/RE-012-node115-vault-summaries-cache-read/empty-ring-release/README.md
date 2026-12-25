# RE-012 #3921 Empty ring replacement and repeat read

Info API, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference revision 22ab735b520da926c0c975091183863ec088e6a2.
Only this packet changes. The prior empty-refresh used the tree sentinel.
Ring-handoff checked empty slice setup but stopped at collector entry.

## Reproduce

At repository root on Linux x86-64 with Python 3.12.3, rustc 1.95.0
(59807616e) and default linker. Two offline locked release builds of
info-api and optimized empty-refresh/empty.rs drivers. Only independent
Rust runs natively.

    p=research/work-items/RE-012-node115-vault-summaries-cache-read/empty-ring-release
    bash "$p/run.sh"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change type is non-ui. offline.log includes ELF VA FDE hashes and raw
instruction edges for two old rows and a new ring of capacity seven
with head three. After the call at 0x2a5837c all four span pointers
equal base even with nonzero head. Tag two enters 0x2382fbc. Equal
first endpoints cause a second span load at 0x2382fcd. Equality there
takes 0x2382fe5 to 0x23831b1, zeroing EAX. Although R15 becomes 24,
the test uses RAX and skips construction via 0x23831c0. This reaches
the same [0,8,0] vector as the tree through a different branch.

The inherited empty-refresh checks observe name releases and backing
storage release under the old header, then [0,0,8,0] including lock.
Re-entering the count query with live zero reaches 0x2969615 via
0x29694b7. Each replace row records old length, capacity, head, initial
state lock, release count, changed, new length and second changed.
Both builds agree on 48/48 rows against VaultSummaryCache. Three
branch inversions fail successor checks. Changing the empty pointer or
the publication length offset fails header comparison.

Synthetic memory and timer hooks, local XADD model and normal records
as in ../empty-refresh. Supplied live count. No scheduling, allocation
internals, serialized response, masks, registration or gate claim.
Next check equal nonzero counts with different live and cached contents.
