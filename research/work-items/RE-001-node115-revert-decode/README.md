# RE-001 #3929 · Revert decoder, typed and raw text paths

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 72ad8b8ccd8c4082faedb0dcd62d071040cd3bff. One S3 residual at
index 120701. Foundation allocation, vendored-crates. This resolves
the [render packet's decoder mismatch](../RE-001-node115-revert-render/README.md)
and independently reproduces the [offset reader](../RE-001-node115-solidity-offset/README.md)
with the public error type. Only the decoder is newly registered.

## Reproduce

At repository root on Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3,
pyelftools 0.33, Capstone 5.0.7. The fetch loop is needed only on a cache
miss. The offline Rust probe takes a function address. Neither probe nor
captured code runs. True replaces the final linker.

```sh
p=research/work-items/RE-001-node115-revert-decode
for d in "$p" "$p/control" "$p/../RE-001-node115-secp-global-contexts"; do
  cargo +1.95.0 fetch --locked --manifest-path "$d/Cargo.toml"
done
for d in work/i5decode11-a work/i5decode11-b; do
  python3 -B "$p/replay.py" --check "$d" > "$d.log"
  diff -u "$p/offline.log" "$d.log"
done
python3 -B "$p/replay.py" --control work/i5decode-a > work/i5control15
diff -u "$p/control/offline.log" work/i5control15
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial positive runs used --record and --register, then make catalogue.
The local lock selects alloy-primitives 1.6.1, const-hex 1.14.0 with std,
and bytes 1.11.1. The [batch 6 tree](../RE-011-node115-evm-identity-batch-6/harness/)
supplies the unmodified MIT alloy-sol-types 1.6.1 source and its locked
alloy-sol-macro 1.8.1. The global contexts packet supplies the allocator
lock. The replay builds the Solidity archive with embedded bitcode and
the probe with -O, checked overflow, ThinLTO and 16 codegen units. These
are compatible inputs to a comparison harness. The original Cargo graph
and unique patch versions remain unknown.

## Evidence

ELF virtual addresses, exclusive ends. Call 0x5bd8526 in RPC formatter
0x5bd84e0..0x5bd866a reaches 0x5bd9010..0x5bd9580 and compares the
result at rsp+96 against tag 3. A later call to 0x5bd9580 renders a
present reason. The decoder checks for at least 36 bytes before testing
the typed selectors. The two word calls at 0x5bd918b and 0x5bd930d
check success tag 12. The typed string path calls 0x5bdafe0, whose
from_utf8_lossy slot resolves to 0x141ca00. The raw fallback calls
from_utf8 through 0x64dfca8 to 0x16815e0. This distinction explains
the [invalid UTF-8 and short-input cases](../RE-005-node115-action-eth-display/README.md).
The error paths reference GenericContractError at 0x94185f and
ContractError at 0x94180d. The latter uses encode_inner at 0x5bdba90.

| role | VA | bytes | raw agreement | outside fields |
| --- | --- | ---: | ---: | ---: |
| GenericRevertReason::decode | 0x5bd9010 | 1392 | 1343 | 1312/1312 |
| string tuple detokenize | 0x5bdafe0 | 154 | 139 | 134/134 |
| Error drop | 0x5bd99c0 | 213 | 198 | 193/193 |
| as_offset | 0x5bd9750 | 119 | 113 | 111/111 |
| encode_inner | 0x5bdba90 | 372 | 336 | 328/328 |
| encode_ssse3 | 0x5bd9eb0 | 319 | 303 | 303/303 |

[records.json](records.json) and [decode.bin](decode.bin) contain the
complete comparisons and unmodified compiler sections. The decoder has
20 four-byte PC32, GOTPCREL or PLT32 fields. The replay checks each
referent and the FDE ends, absence of a decoder LSDA, and both helper
exception tables. [offline.log](offline.log) records two-build agreement
and rejection of changed opcodes, shortened extents and changed destinations.

## Distinguishing control and limits

The [control lock](control/Cargo.lock) resolves bytes 1.12.2. All other
resolved versions stay fixed. The decoder still matches. The destructor
does not. At +0x74..+0x80 the control loads the value at rbx+48 into
rdi. The target and 1.11.1 instead take its address before the indirect
call at +0x84 through slot +32. The two versions' bytes.rs Vtable::drop
first arguments are respectively a raw pointer and a mutable AtomicPtr
reference. Seven differences outside relocations remain in the control,
with the LSDA still equal. See [control log](control/offline.log),
[records](control/records.json) and [raw objects' text](control/decode.bin).
This makes matching the decoder alone insufficient to infer dependency ABI.

The earlier batch-6 configuration produced 1404 bytes at 16 units. The
present configuration also produced 1404 at four units in exploration.
Six selected FDEs agree outside fields. Five already have registrations.
Dynamic Bytes vtable selection, external helpers, CFI and complete link
identity remain open. No gate change. Next compare the conversion caller
at 0x5bdd2f0 that supplies the RPC renderer with revert data.
