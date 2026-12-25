# RE-002 · #11363 · Which status digits does the HTTP/1 response encoder use?

**2,700/2,700 bytes match** a fresh build at `[0x61ac0b,0x61b697)` in
`.rodata`. The response encoder selects this copy even though the registered
table at `0x486995` has identical contents. Only the former interval is
new here. Foundation / vendored-crates, whole-ELF area 4 of #3929.

Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Discovery began at `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`.
The shared checkout advanced during analysis. The verified base is
`c6a201f3d929ab621c6d81e0a853e1f9382fce58`, with local origin/main
`4777e4091375cc1917d6a0fa6e9704853f30d3d7`. No network or PR submission.
Addresses are ELF VAs, ends exclusive. File offsets equal VAs for
`.rodata` and the frame sections. Subtract 0x1000 for `.text`.

## Evidence

- Change types: non-ui
- Test results: [Offline replay](validation.log) passed on the verified base, including two separate object builds, all 900 entries, seven negative controls and byte comparisons of the retained outputs. Central repository checks belong to the coordinator.
- Proof of change: The [object audit](../RE-002-node115-data-objects/README.md) reports 0/2,700 at `61ac0b`, with no overlapping equal range. The checker reads each current data shard separately. Only the [earlier copy](../RE-001-node115-decoder-literal-rodata/README.md) overlaps either interval. [The raw results](records.json) retain both the old audit row and the new comparison.
- Runtime logs: [validation.log](validation.log) records static analysis and compilation only. No captured executable was run.

### Observations

The unwind header points to FDE `0x11b4084`. Its CIE at `0x103d604`
specifies signed PC-relative four-byte addresses. The decoded extent
`[0x2e5ef30,0x2e61e64)` matches registry entry
`node115-i3929-hitoa-2e5ef30`. The [disassembly](path.txt) starts at
the HTTP/1.1 prefix and ends after the following space has been appended.

| VA | Operation |
| --- | --- |
| `0x2e5f77b` | Load the 16-bit status at +0x68. The following comparison branches away for values below 100. |
| `0x2e5f799` | Subtract 100, zero-extend the low word, then multiply by three. |
| `0x2e5f7a3` | `48 8d 0d 61 b4 7b fd` selects `0x2e5f7aa - 0x2844b9f = 0x61ac0b`. |
| `0x2e5f7ae`, `0x2e5f7b8` | Read byte +2 and word +0 of the indexed entry and copy them to the output. The length grows by three at `0x2e5f7c7`. |

The full `.text` scan found one REX.W RIP-relative LEA candidate into
this interval. The instruction is present when disassembling from the FDE
start. Other address forms and indirect references remain unmeasured.
No upper-bound test is inferred here. The published constructor requires
100 through 999. Those endpoints index offsets 0 and 2,697.

## Implementation and comparison

[probe.rs](probe.rs) calls `StatusCode::as_str` from the unmodified
`http-0.2.12/src/status.rs` module. [The existing harness lock](../RE-002-i3929-hyper-itoa-census/harness-h1/Cargo.lock)
authenticates the cached http and hyper archives. Hyper 0.14.29
`src/proto/h1/role.rs` line 401 uses the status string on this path.
The dependency attribution is an inference. Other versions can share it.

Both rustc objects are identical. The wrapper's PC32 relocation at +0x16
with addend −4 targets section 23, size 2,700, with no input relocations.
[digits.bin](digits.bin) contains that complete compiler input section
([upstream MIT notice](LICENSE-http-MIT)). All bytes agree unmasked.
The verifier independently checks each decimal triple and excludes
overlapping relocation writes in `.rela.dyn` and `.rela.plt`.

The [retained Hyper build](../RE-002-i3929-hyper-itoa-census/README.md)
has one relocation in `[0x2e5f754,0x2e5f7eb)`, PC32 at FDE +0x876.
Applying `S - 4 - P` at `P = 0x2e5f7a6` with the observed table VA
reproduces 151/151 bytes. The old record omits the relocation symbol.
This establishes consistency at the observed placement. It does not
predict linker layout. Using the equal twin or shifting S by one fails.
So do shifting the data, truncating one byte and flipping bit zero at
offsets 0, 1,350 or 2,699 individually.

## Reproduce

From the repository root on Linux x86-64, use Python 3.11+, rustup with
1.95.0 installed, and both locked archives in the local Cargo cache.
The run used Python 3.14.10 and GNU objdump 2.47. The only builds are
serial rustc object emissions with one codegen unit and no link.
[verify.py](verify.py) writes temporary files in the ignored worker
directory. [replay.sh](replay.sh) also compares the raw outputs and
disassembly, stripping trailing whitespace and nearest-symbol annotations.

```sh
p=research/work-items/RE-002-node115-i11363-pair-b
bash "$p/replay.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

The full Hyper caller remains unmatched at 11,196/12,084 raw bytes.
Excluding the retained 241 four-byte relocation fields for diagnosis
leaves 32 differing bytes at four immediates, listed in the records.
Calls, helper targets, the rest of the encoder and global placement
remain open. No registry, code coverage or acceptance gate changes.
A next check is to recover the original Hyper object symbol for +0x876
and compare its section identity directly with this probe.
