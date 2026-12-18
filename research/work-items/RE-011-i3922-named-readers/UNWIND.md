# RE-011 #3922 · Exception handling in nine named argument readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component evm-rpc. The source comparisons are in this packet and
[the earlier struct reader rebuild](../RE-002-node115-elf-json-struct-readers/README.md).
This follow-up addresses their exception metadata. No new code windows or gates.

## Reproduce

From repository root with the same tools as README.md. Use fresh output
directories. The two hash builds select just the first crate of the earlier
packet. Only offline Rust compilation and ELF parsing are required.

```sh
p=research/work-items/RE-011-i3922-named-readers
for d in work/read2 work/read3; do bash "$p/build.sh" "$d"; done
base=research/work-items/RE-002-node115-elf-json-struct-readers
for d in work/hash-a work/hash-b; do
    CARGO_INCREMENTAL=0 RUSTFLAGS="-Csymbol-mangling-version=v0" \
    cargo +1.95.0 rustc --manifest-path "$base/Cargo.toml" --offline --locked \
        --release --quiet -j4 --target-dir "$d" -- -Csave-temps -Clinker=true
done
python3 -B "$p/compare.py" work/read2 work/read3 work/hash-a work/hash-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

All addresses are link-time VAs. frames.json retains each target FDE, CIE and
LSDA address, common byte strings, decoded sites, and compiler symbol.
Site offsets, landing pads and call offsets are relative to each reader.
The zero pad sentinel indicates no landing pad. unwind.log records the replay.

| Reader | Bytes | LSDA | Sites | First direct drop destination |
| --- | ---: | --- | ---: | --- |
| 0x1e64540 | 1842 | 0x1d477c | 12 | 0x1da7730 |
| 0x1e6e3c0 | 1813 | 0x1d4d54 | 13 | 0x1d92f80 |
| 0x1e74760 | 1813 | 0x1d51b0 | 13 | 0x1d92f80 |
| 0x1e94260 | 1526 | 0x1d6698 | 13 | 0x1da81a0 |
| 0x1ec4460 | 1813 | 0x1d8708 | 13 | 0x1d92f80 |
| 0x1f16510 | 1813 | 0x1dc0d0 | 13 | 0x1d92f80 |
| 0x1f1ee60 | 2347 | 0x1dc5e8 | 14 | 0x1d92520 |
| 0x1f4cb80 | 2201 | 0x1de808 | 14 | 0x1d92f80 |
| 0x1f92200 | 1526 | 0x1e1a74 | 13 | 0x1da81a0 |

The rebuilt STT_FUNC bytes match each registered candidate exactly. The
16,694 target bytes match outside compiler relocation fields. The object
and target agree on all nine ranges, CFA programs including padding, CIE
contents, personality, LSDA and types under tools/unwind_compare_115.py.
This compares link-dependent CIE and LSDA pointers by referent, including
rust_eh_personality at 0x5cad7b0. There are no positive type entries.
All 118 call-site rows match and their ranges and landing pads respect
decoded instruction boundaries. The verifier detects independent changes
to each of the six comparison fields and a truncated body for each reader.

Each reader has six ordinary nonzero landing pads. Two lead to the same
deallocation call through 0x64df4a0 (0x635de30). Four lead to distinct
call sites for the direct destination in the table. All four calls are
protected by action 1 with filter -1. The number and receipt readers cover
them in one range each, the hash readers in two ranges each. The action
lands on the call through 0x64df4c0 (0x1680cab). For instance the receipt
reader's cleanup at 0x1e64c22 calls 0x1da7730 at 0x1e64c2c. Its secondary
pad starts at 0x1e64c6c. These edges are consistent with dropping a pending
result and terminating on panic during cleanup, as suggested by the Rust
relocation roles. They do not establish the helper types or implementations.
No runtime exception was injected. Whole-image placement and coverage of
other readers remain open. Next compare the two-field number readers' cold
paths before projecting this cleanup structure onto them.
