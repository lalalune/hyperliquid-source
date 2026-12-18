# RE-001 #3929 · Cleanup after transaction error conversion

Linux AMD64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation allocation, dependency rust-core. Base 25197b1045. The S3
empty-attribution row [0x5bd7a40, 0x5bd7aa1) is the only comparison claimed.
All addresses are ELF VAs. Is this the destructor for the transaction error
passed into the converter at 0x5bd74a0?

## Evidence

The converter FDE [0x5bd74a0, 0x5bd79af) has LSDA 0x3fcb84. Its cleanup
at 0x5bd799a tests the low dword against 6 and skips the call on equality.
The call at 0x5bd79a2 reaches this 97-byte FDE. The normal switch uses
0x940dc0. Entry 6 goes to 0x5bd758c, reads pointers at +8 and +16,
copies two 32-byte values and frees both allocations. Calls at 0x5bd7662
and 0x5bd77c9 use 0x64ec250, relocated to 0x5be0180. That display
routine's table at 0x941e90 maps tag 0 to the priority fee message at
0x941f2e and tag 6 to the lack-of-funds / max-fee template at 0x44f8f3.
The replay verifies both table edges, both literals and the cleanup edge.
See also [the RPC inventory](../RE-011-i3922-evm-rpc-owned-inventory/inventory.tsv).

At 0x5bd7a40, tags 7 through 31 and tags below 6 return immediately.
Tag 6 frees both boxes with size 32. For the remaining valid tag, 32,
the signed capacity check at 0x5bd7a86 skips borrowed or empty storage.
A positive capacity supplies the size for the shared tail deallocation.
The FDE has no LSDA. Behavior for invalid tags is outside the claim.

## Inference and comparison

These edges support revm_context_interface::result::InvalidTransaction,
specifically LackOfFundForMaxFee and Str. A layout-only probe with two
boxes and a Cow also matched after including a pair of u128 values in a
payload. Omitting that pair allowed a niche representation with extra
tag decoding. Drop glue alone cannot prove the source type or version.

[invalid.rs](invalid.rs) instead instantiates the real locked 41.0.0
type. [invalid.bin](invalid.bin) is its complete compiler section.
[comparison.json](comparison.json) records both GOTPCREL fields at 57
and 93, width 4 and addend -4. Both name _rjem_sdallocx and point to
0x64df4a0 with RELATIVE addend 0x635de30, a registered jemalloc function.
91/97 bytes agree raw, 89/89 outside those fields. The original library
lock, remaining caller semantics, complete display code, unwind bytes
and whole-program linkage remain open. No gate change. Next reconstruct
the tag conversion at 0x5bd74a0 against the display and cleanup edges.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33 and cargo/rustc 1.95.0.
The script builds only the selected packages from existing lockfiles,
then compiles an MIT probe with -O and overflow checks. Use cached
dependencies or cargo +1.95.0 fetch --locked for each manifest. The
verifier reuses the account packet's static comparator and checks
the #115 digest before analysis. From repository root,

```sh
p=research/work-items/RE-001-node115-revm-invalid-drop
for d in tx-a tx-b; do
    python3 -B "$p/replay.py" --check "work/$d" > "work/$d.log"
    diff -u "$p/offline.log" "work/$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Generation uses --record then --register, followed by make catalogue.
[offline.log](offline.log) records the original differences and rejection
of a changed range check, either changed GOT displacement and truncation.
No captured code ran.
