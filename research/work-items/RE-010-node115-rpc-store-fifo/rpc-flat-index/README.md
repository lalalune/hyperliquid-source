# RE-011 #3922 — RPC store flat entry and removal ranks

Component evm-rpc, Linux x86-64 #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 22ab735b520da926c0c975091183863ec088e6a2. The existing RE-010
store packet supplies the authenticated caller records. The logical Store
uses BTreeMap throughout. This adds executable sorted-ring searches to
src/node115-rpc-store-fifo/{lib,flat}.rs alongside that model.

## Reproduce

From root run
`bash research/work-items/RE-010-node115-rpc-store-fifo/rpc-flat-index/check.sh`.
See offline.log (checkout prefix removed), Python 3, pyelftools 0.33,
Capstone 5.0.7, rustc 1.95.0 LLVM 22.1.2, existing Cargo.lock. The script
builds the crate twice with rustc --edition=2024 -O --crate-type=lib --emit=obj.
Only independent tests execute. Temporary objects and Cargo output use work/.

## Evidence

The parent verifier reads actual FDEs and checks the instruction records.
ELF VA calls at 0x57e69f1 and 0x57e6b5f/0x57e6c9b reach transaction entry
and removal. Their calls 0x4dcccb8 and 0x4ddd61a reach [0x57f5ee0,0x57f60cc).
Block calls 0x57e6d82 and 0x57e7048 lead via 0x4dcae45 and 0x4ddf128 to
[0x57fb730,0x57fb90d). The callers test the tag in RAX and use RDX as a
logical rank. Strides are 40 (0x57f5fbc..0x57f5fc5) and 408 (0x57fb7fc).
Both compare the first 32 bytes. The typed trailing words model only size
and alignment. Unique keys in ascending unsigned byte order are assumed.

## Implementation and comparison

The two independent VecDeque searches build identically twice. Transaction
477/492 and block 462/477 bytes agree in unlinked objects. Each has five
GOTPCREL relocations with addend -4, including the transaction loop's
cached memcmp pointer at +0xbd. Resolve each against the verified GLOB_DAT
memcmp slot 0x64dfb50. All 492/492 and 477/477 placed bytes agree, zero
masks. Raw object, placed and target hex are in offline.log. This is a
placement calculation, with no linked ELF or libc body claim.

## Results and limitations

Seven tests passed in debug and release, including all eight head positions
at lengths 0 through 8, hits, insertion ranks and unsigned high bytes.
Both comparisons reject a 31-byte comparison and a displaced import.
The initial comparison harness assumed only indirect calls and identical
width-immediate positions. Inspection showed a cached load and different
instruction scheduling. The replay checks each form explicitly.
make verify passed on base. make catalogue-check reported stale
research/catalogue/byte-coverage.json on this checkout. No registry edits.
These are existing foundation windows node115-alt-l1map-rows-57f5ee0 and
node115-foundation-map-wide-57fb730. Associate the RPC callers without
adding bytes. No gate requested. Native payload ownership, tree conversion,
and end-to-end Store wiring remain open. Next examine how entry misses
select flat insertion versus promotion.
