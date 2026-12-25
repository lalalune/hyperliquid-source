# RE-004 #3913 · fees · part-fees-02 · compact cap placement

Linux x86-64 #115 ELF VAs, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Tested tree f9da05f51bbdb6ffc24375b003743eac78660f8a. Static offline work only.
This packet adds the verifier, its output, this account and their manifest.
No Rust edits, new windows or gate changes.

## Question and scope

Can independent evidence predict the 106 differing bytes in the registered
node115-fees-open-order-cap-2a82220 window? The existing
[cap comparison](../RE-004-node115-open-order-cap/README.md) lists linked
destinations. Here the held-out body supplies no displacement to the predictor.
The [raw threshold](../RE-014-raw-threshold-115/README.md) no_std library
has no Cargo dependencies. Its enter, after_sum_diagnostic and
after_secondary_diagnostic APIs seed separate points. input_only_driver.rs
is a std stdin adapter, excluded from the library build. The enclosing
check_open_order_cap in src/node115-fees/src/open_order_cap.rs uses std
collections and LazyLock and inlines the arithmetic independently.
The catalogue seed list is empty. The index start and next interval agree
with the parsed .eh_frame range here.

## Observations

The call at 0x23ede73 in the FDE starting 0x23ebea0 selects
[0x2a82220,0x2a825b2). All 214 instructions are reachable in the local
CFG with calls falling through. At 0x2a824dc carry branches before the
unsigned secondary test at 0x2a824e5. The quotient clamp is 4000, the
increment 1000 and 0x2a82523 selects on strict unsigned below.

* The independent fold at 0x2a8ae60 supplies two direct lookup edges,
  default records with initializer relocations, guard offsets 120 and 80,
  Once vtables, adjacent locations and overflow sites. The four vtable
  methods match compiler output outside three four-byte RELA fields each
  (48 bytes excluded in total for these helpers). Their inner destinations
  remain unchecked. The log includes method hex and those relocations.
* Sibling 0x5495210 supplies the constant pool xref and confirms the
  predicate GOT and count default. The compact [row](../RE-004-node115-open-order-row/README.md)
  uses +0x978 and the same relocated count slot. Peer identities use registered
  FDE starts and verified body hashes. GOT slots are unique R_X86_64_RELATIVE
  entries for the selected callees.
* The immutable ET_REL body has 808/914 equal bytes, including two incidental
  equal bytes in fields. All 806 fixed bytes match. For types 2, 4 and 9
  (PC32, PLT32 and GOTPCREL), evaluate destination VA plus signed addend
  minus field VA, selecting the GOT slot for type 9. All 27 four-byte
  predictions match with site-specific bindings. No cap bytes are masked.
* Both +0x1f3 and +0x333 reference the same compiler symbol for once.rs
  219:20. The fold pairs the perp table with 0x648c4c0 and spot table with
  0x6476b48. Their file pointers and record bytes agree. Binding both sites
  to either one leaves **911/914** equal under the other predictions.
  The opposite site's low three displacement bytes disagree in each trial.
  Independent one-bit corruptions of the spot location, carry condition
  and clamp immediate also fail.

## Inference and limits

Mapping compiler sites by lookup group and local track_caller position
explains the split and all field values. A single ordinary symbol binding
cannot express it in this object. The original codegen unit partition
remains unknown. This is a placement candidate for the existing row only.
No linked identity claim. The local row helper is 134 bytes versus 367
in #115. The local stderr reporter differs from the target hook and the
diagnostic file names differ. The verifier checks placement roles, without
establishing helper behavior, unwinding equivalence or whole ELF layout.
Next test whether separate compilation of the two lazy initializers can
produce distinct location symbols while retaining this cap body.

## Replay from repository root

    make doctor
    make verify
    P=research/work-items/RE-004-node115-part-fees-02-proof
    python3 "$P/verify.py" >work/f2replay
    cmp work/f2replay "$P/offline.log"
    (cd "$P" && sha256sum -c MANIFEST.sha256)

Doctor passed. Baseline verify passed signature and import checks then
failed verify_packets on src/node115-agent-erase-state/nonce.rs digest
mismatch outside this change. Run the remaining commands independently.
The verifier runs rustc +1.95.0 --edition=2021 -Copt-level=3
-Coverflow-checks=on with --test for each source, runs both test binaries
with --test-threads=1 (2 + 3 passed), and uses --crate-type=lib --emit=obj
for the cap. offline.log records source hashes, versions, xrefs, hex,
relocations, negative results and tests. Only reconstructed tests run.
