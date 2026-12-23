# RE-002 #11389 · IDNA source locations in node #115

Can released idna 1.0.3 reproduce the file names and panic locations used by
the UTS #46 and Punycode code in Linux x86-64 #115? Foundation dependency
`vendored-crates`. Target SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `bf0aa906413e5f939677e90712503e713629347f`.

## Issue and baseline

The supplied lalalune #11389 remains valid. The generated progress table
has 60,138 qualified of 60,200 vendored windows. Its example at ELF VA
0x2e9ef80 already qualifies as node115-p14-idna-2e9ef80. The part-14 IDNA
and idna-punycode-encode packets compare code. None of these 56 data
intervals intersects the base catalogue's 17,078 data windows. The seed
catalogue is empty. This packet adds candidate data comparisons only.

## Offline reproduction from root

Use the pinned ELF, work/index/node-115-fde.tsv and the offline Cargo cache
(default /usr/local/cargo on Boat). The crate source must be unpacked there.
Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, GNU objdump 2.42,
rustc 1.95.0 (59807616e), cargo 1.95.0 (f2d3ce0bd).

```sh
p=research/work-items/RE-002-node115-i11389-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
```

Preflight ran `make doctor` and `make verify`. The latter passed artifact
authentication and imports then stopped at the existing tools/elf_index.py
packet digest mismatch. Initial xref inspection used
`objdump -d -Mintel --start-address=0x2e9ef80 --stop-address=0x2ea198f artifacts/node/115/hl-node`.
Lock creation used
`CARGO_HOME=/usr/local/cargo cargo +1.95.0 generate-lockfile --offline --manifest-path "$p/Cargo.toml"`.
build.sh gives the complete replay build command. Cargo selects the licensed
idna package directly (MIT OR Apache-2.0, checksum in Cargo.lock). probe.rs
anchors the dependency graph and contributes no comparison bytes. Release
opt-level 3, overflow checks on, one CGU, no LTO requirement. The compiler
path prefix is remapped to the observed vendor prefix. New scripts are MIT.

## Observations

For each whole 24-byte input section the replay resolves R_X86_64_64
at +0 through its symbol and addend into the compiler string pool. It
indexes the emitted objects by file, line and column. Both NUL-terminated
names occur uniquely in .rodata. All .rela.dyn entries naming those two
addresses lead to matching .data.rel.ro records. The first eight bytes
are zero on both sides. compare_data checks each R_X86_64_RELATIVE and
its exact addend separately. No other fields are masked. Bytes +8..23
are u64 name length excluding NUL and u32 line and column, little endian.

| File | Name VA | Bytes with NUL | Target records | Distinct source positions |
| --- | --- | ---: | ---: | ---: |
| uts46.rs | 0x44e768 | 56 | 31 | 36 |
| punycode.rs | 0x447059 | 59 | 23 | 25 |

54 × 24 + 115 = 1,411 raw-equal bytes, including 432 relocation bytes.
Eight source-only positions remain in offline.log. UTS #46 line 221
column 21 occurs twice in the target. records.json lists 72 RIP-relative
LEAs in nine functions as [FDE start, exclusive end, instruction VA, hex].
The scan decodes complete indexed FDEs starting in [0x2e9d000,0x2eac000).
For example 0x2ea17dc (488d3d4de95b03) reaches 0x6460130 for uts46.rs
1122:21. Two FDEs reference 0x6460758 for punycode.rs 307:19.

Two clean builds produced identical idna objects. Replay checks source.bin,
records.json, offline.log and candidates.json byte for byte. Per target
record it rejects a low-bit flip in length, line and column independently
and a shifted relocation destination, 216 failures required. The two file
groups also reject each other's records. candidates.json is a separate
proposed shard for coordinator review. Pin records.json and source.bin
when integrating. No registry or milestone changes.

## Interpretation and limits

The compiled positions support compatibility with idna 1.0.3. The vendor
prefix is a build input. Neither version uniqueness nor the production
dependency graph follows from this test. The cached ICU 2.0 and smallvec
1.15.1 dependencies differ from earlier code probes. Xrefs outside the
scan, indirect uses, adjacent adapter locations and the reported part-14
callee size discrepancy remain open. Next compare the adapter locations
against a release matching its observed line numbers. No captured execution.
