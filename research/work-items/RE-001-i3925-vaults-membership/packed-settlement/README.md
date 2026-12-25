# RE-010 #3925 · Admitted transfer through both packed vault writers

Vaults, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base ee0e0c47cccb5b0e308a917216b92714cda23782.

## Evidence

Change types: non-ui

Proof of change: before.txt records the missing packed continuation on
the base. Admitted::move_packed in src/node115-vault-weight-update/reserve.rs
now consumes the admission token and applies both movements to the same
detached ledger, index, row and membership buffers. This lets credit
observe the debit's new bucket, rehash, insertion and saturation.

Runtime logs: results.txt gives Rust input hashes, tools, comparison
hashes, event counts and mutation results. ELF VAs in ../displaced-writes/sites.txt
and sites.txt fall within FDE [0x44ae810,0x44af2e1). Static evaluation
starts at 0x44aed88 with source at rsp+48, vault at rbp+140, units in
r13 and context in r15. At 0x44aed93 slot 0x64e7170 resolves to
0x447db40. The store at 0x44aedac follows signed subtraction from the
reloaded aggregate. The direct call at 0x44aeddd reaches 0x4472ea0
before the second reload and add. Stop at 0x44aedfc after the store.
The debit overflow path at 0x44af13c selects signed minimum for these
nonnegative amounts and reports via 0x64e4ea8 before rejoining. The
credit aggregate overflow edge at 0x44af16d is absent from unmodified cases. With no
intervening aggregate mutation the second addition cannot overflow.

Test results: the five source/vault combinations per rotation exercise
vacant debit, vacant credit, same vacant key, distinct occupied keys
and same occupied key. Amounts cover 0, 1, 123 and signed maximum.
Events 1, 2 and 3 denote debit row, debit aggregate and credit row
overflow in observed order. The comparison includes the three event
bytes, 1200 context bytes, 608 row bytes, 592 index bytes and 232
membership bytes. Only appended row padding [116,120) and [148,152)
is restored to input fill 173. Controls redirect one aggregate store
at a time eight bytes earlier in the static model.

Both profiles passed 32 Rust tests and matched 320/320 transfers after
masking 1536 raw padding differences. Eight transfers reported all three
overflows in order. Each aggregate store mutation changed 300 outputs.

## Reproduce at repository root with FDE index

    p=research/work-items/RE-001-i3925-vaults-membership
    q=$p/packed-settlement
    bash "$q/sites.sh" | diff "$q/sites.txt" -
    bash "$q/check.sh"

For the baseline overlay the packet on the base and run through the
first probe compile. Default linker. Importing the displaced-writes
fixtures also runs its 384 checks per profile. The sibling disassembly
diffs verify writer, lookup and reserve bytes. Static comparison only
with synthetic inputs, signed lane model, copy, compare and diagnostic
hooks. Admission inputs are supplied to obtain the Rust token. New
storage allocations are excluded. An adapter stop retains any prior
completed movement. No claim for target error handling, full transfer,
unwind, compiled identity, registry or gate. Next follow the context
read after 0x44aedfc into weight preparation.

The first negative run (control-first.txt) stopped in the packet hook
at 0x44af18e. Redirecting the debit store can expose an unchanged high
aggregate to credit. The replay now recognizes that report as event 4
on mutated inputs and checks its metadata. The Rust implementation was
unchanged by this correction.
