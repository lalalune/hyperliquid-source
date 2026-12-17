# RE-009 #3910 checkpoint listing I/O error views

Storage, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 29f451948efe466de072b967c37ce82cda39d7c6. Linked ELF VAs.

## Evidence

Change types: non-ui

Proof of change: The preceding listing-error-drop packet traces the
0x4468ec4 failure to the I/O constructor and destructor. The foundation
modified-time packet supplies table identities. This comparison adds
complete compiler bodies for ten selected methods behind those tables.
It also distinguishes two 16-byte constants whose access instructions
alone would give the same comparison outcome.

## Reproduce

Test results: Run from the project root with the offline Cargo cache
and Rust 1.95.0 on Linux x86-64.

```sh
q=research/work-items/RE-009-node115-checkpoint-scan-errors/listing-error-methods
bash "$q/replay.sh" > work/listing-methods.log
cmp work/listing-methods.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: offline.log includes two-build checks for the destructor
and methods, target bytes, compiler bytes, destination and data checks,
and JSON records. No captured execution. The replay builds the sibling
listing-error-drop/listing.rs twice with the diagnostic-construct lock,
parent manifest and two-unit ThinLTO flags recorded in replay.sh.

## Implementation and comparison

Table 0x63fa3a8 slots +8 and +16 yield accessors 0x14cb640 and
0x14cb900. The borrowed view starts at payload +56 with table
0x63f8f58. The boxed view retains the base and uses 0x63f9c18.
Their layouts give size 8 and 64 respectively with alignment 8.
Each +40 Display table shares drop and fmt with its parent.
Boxed Display calls the +8 accessor then dispatches through +32
(0x5ca84b0). Boxed source and cause both dispatch through +48
(0x5ca8760), distinct from the inner cause at +72 (0x5ca8730).

## Results and limitations

Five raw and five normalized complete FUNC/FDE matches across 113
bytes. Only four-byte PC32 and GOTPCREL fields from compiler RELA
records are masked. All 113 byte mutations and 22 slot changes rejected.
Both descriptions reference the same 40 bytes at 0x4649a2. The inner
type ID matches 0x451540, also used by the downcast. The boxed ID
at 0x4511e0 differs in both builds. Its accessor is code-only evidence.
The mismatch cause remains open.

Controller candidates for rust-core are 0x14c5950, 0x14c58a0,
0x14c5a40 (retain data mismatch), 0x14c5780 and 0x14c58d0.
For vendored-crates anyhow use 0x14cd240, 0x14cd390 and 0x14cd380.
Descriptions 0x14c5750 and 0x14c5760 already have registrations.
No new claim for the inner std methods, complete linked identity,
filesystem behavior or full gates. Next trace the inner Display
variant selection and jump-table data reached from 0x14cd390.
