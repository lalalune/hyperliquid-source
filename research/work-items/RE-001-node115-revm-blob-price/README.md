# RE-001 #3929 · REVM blob gas price Display adapter

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7a5603e65f. Foundation, rust-core. Which arguments use the
unattributed 83-byte FDE [0x5be3e60, 0x5be3eb3)? All addresses are
ELF virtual addresses. RE-001-i11390-w11n25-u128-decimal-ref noted
this second copy while analyzing 0x5bdb6d0. This probe uses the public
REVM caller and follows the actual compiler symbol in its relocation.

## Evidence

At 0x5be0184 the error formatter loads an eight-byte discriminant.
It dispatches through signed offsets relative to 0x941e90. All 33
entries agree with the rebuilt InvalidTransaction Display table.
Index 18 reaches 0x5be0565. There the two references point to
input +16 and +32. A single LEA at 0x5be0581 provides the formatter
stored at rsp+32 and rsp+48. The public revm-context-interface 41.0.0
BlobGasPriceGreaterThanMax arm supplies two u128 references, first
block_blob_gas_price then tx_max_fee_per_blob_gas. The 63-byte
format sequence at 0x442660 agrees in full.

The referenced core Display implementation dereferences a pointer
and loads two limbs, uses a 39-byte decimal buffer at rsp+1 and
calls 0x167d430. It passes the resulting suffix with positive sign
and empty prefix to Formatter::pad_integral via 0x64dfa00. The
RELATIVE addend is 0x167e9d0. The compiler's decimal helper references
the same 200-byte digit-pair table four times. Its complete contents
match 0x46ea12, including 00 and 99.

## Reproduce

Linux AMD64, Python 3.12.3, pyelftools 0.33, rustc 1.95.0
(59807616e), LLVM 22.1.2. From repository root, with the existing
Wave 3 lock cached, the Rust probe takes the Display method's
address. build.sh builds only its dependency graph offline and
emits ThinLTO objects with eight probe units and overflow checks.
No captured executable runs.

```sh
set -eu
p=research/work-items/RE-001-node115-revm-blob-price
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/blob-price-a work/blob-price-b; do
    python3 -B "$p/replay.py" --check "$out" >"$out.log"
    diff -u "$p/offline.log" "$out.log"
done
```

Initial capture used --record and --register before make catalogue.
Two builds reproduce objects.bin and records.json.

## Results and limits

| Complete FDE | Bytes equal raw | Equal outside object fields |
| --- | ---: | ---: |
| 0x5be3e60 adapter | 76/83 | 75/75 |
| 0x5be0180 caller | 1,255/1,427 | 1,231/1,231 |
| 0x167d430 decimal helper | 1,256/1,312 | 1,256/1,256 |
| 0x167e9d0 padding helper | 1,243/1,265 | 1,237/1,237 |

Only the adapter is registered. The caller, helpers and other
copies receive no additional credit. Masks are the recorded
four-byte PC32, PLT32 and GOTPCREL fields. Every target displacement
is checked. The replay rejects each redirected field, a changed
first byte and truncation in every body. None has an LSDA.
Other error literals and formatters, helper panic locations,
nested imports and indirect calls, CFI and exact source lock
are still open. No gate change. Next trace which transaction
validation branches construct the price error in this layout.
