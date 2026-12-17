# RE-012 #3921 Address-selected account through the tenth response value

Info API. Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base de9d85fb9a4fad2c79805ea8dd8d719499128a9b.
Independent MIT Rust in src/node115-position-integer/lookup_response.rs
and shared forward iterator extracted in snapshot_response.rs.

## Reproduce from project root

    d=research/work-items/RE-012-position-integer-115/lookup-response
    python3 "$d/check.py" | cmp - "$d/offline.log"
    rustfmt --edition 2021 --check src/node115-position-integer/{lookup_response,snapshot_response}.rs "$d/driver.rs"

Linux x86-64, temporary rustc 2021 rlibs, no Cargo changes. Only synthetic
drivers execute. See offline.log for tools, dependency digests, FDEs,
RELATIVE slots, static disassembly and comparisons. Historical replay
uses snapshot-response/check.py and grouped-flat/check.py. The old log
is preserved. The new replay requires exact output including all eight
negative counts with only the explicitly recorded source hash replaced.
Deliberate unused-variable mutations can warn.

## Observations and interpretation

ELF VAs, text offsets subtract 4096. The first three calls use RBP.
0x2b9205a copies 20 bytes from R14 and passes the copy with R15 to
0x446bdd0 via slot 0x64e5078. That function uses owner+0x60 and
owner+0xa8 for separate collections. 0x4716be0 and 0x47171f0 handle
empty and singleton branches directly. The indexed predicates at
0x3ee6740 and 0x3ee6af0 use the same 16+4 bytes at offsets 128
and 88 respectively. Wrappers bound returned indices and scale by
152 and 112. The model searches valid unique-key slices. No physical
hash or corrupt native index behavior inferred. Misses project the
empty descriptor and zero seed from initializer 0x44e9f40 under the
completed lazy initialization premise in RE-001-node115-quantity-source.

The selected row supplies its own header, storage and +72 seed.
Mode four uses the same direct prices as the earlier passes even for
grouped output. See reserve-fold for detailed arithmetic. The reserve
read uses +72 in the other row type. RAX is saved in R12 before the
position producer, converted at 0x2b92350, divided at 0x2b9237c and
stored at output+96. The previous arbitrary account-word callback
is unnecessary on this joined path.

## Validation and limits

Python independently supplies a second account with a wrapped ring or
leaf and two known products, 2800000 and -1200000. It replaces only
the prior tenth expectation, checks lookup ordering and propagates
earlier and later stops. Cases include final-byte decoys, missing rows,
special bypass, saturation, invalid storage, zero cap and product overflow.
Image is a host stop. Native diagnostics are assumed to return. No native
execution, ABI, byte placement, normalization or full gate claim.
Next trace the grouped tag-zero word through 0x24226c0 to 0x2c8002b.

1080/1080 per opt 0 and 3, with 603 responses, 200 early summary stops,
200 lookup stops and 77 later response stops. All eight joined mutations
diverge, including 580 differences on substitution of the supplied seed.
