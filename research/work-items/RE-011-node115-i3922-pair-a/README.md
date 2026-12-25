# RE-011-node115-i3922-pair-a · EVM RPC response copy

Can independent Rust reproduce the helper that consumes a MethodResponse
at five call sites in the HTTP request poll, including allocation failure?

- Component `evm-rpc`, #3922. Linux x86-64 node #115 only.
- Target `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Checked out initially at `c46f43fc0e5afb0a7209083e0039c82aabd73194`.
  The shared checkout advanced to `ad09a43daae7968257e53642b9a83bf38569deaf`,
  the reference for this packet. The generated EVM RPC row there has
  165 first-party windows and 195,259 bytes. The earlier 158-window
  count is stale. No registered window overlaps this helper.
- MIT probe and verifier. No registry edits or gate request.

## Reproduce

Run from the repository root on Linux x86-64. Python 3.14.10, Capstone
5.0.7, rustc 1.95.0 (59807616e, LLVM 22.1.2), GNU objdump 2.47.
All inputs local. Only compilation and static reads, no captured execution.

```sh
set -eu
p=research/work-items/RE-011-node115-i3922-pair-a
w=work/i3922-pair-a
mkdir -p "$w"
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x16bff00 --stop-address=0x16bff9e artifacts/node/115/hl-node
CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 python3 -B "$p/verify.py" > "$w/replay.log"
cmp "$p/offline.log" "$w/replay.log"
```

The verifier runs the following command twice in separate temporary
directories under `$w`, then once with `--cfg unhinted`. No Cargo graph,
linker or other crates are required. Initial capture used
`python3 -B "$p/verify.py" --record`. Replay compares both saved outputs.

```sh
rustc +1.95.0 --crate-type=lib --edition=2021 -O -Ccodegen-units=1 -Coverflow-checks=yes --emit=obj "$p/response.rs" -o "$w/response.o"
```

## Evidence

Change types: non-ui

Proof of change: The [into_json comparison](../RE-010-i3919-jsonrpsee-into-json/README.md)
identified this unregistered caller. The [HTTP poll](../RE-011-i3922-evm-rpc-handlers-and-errors-115/README.md)
ties it to the EVM RPC path. This adds the complete 158-byte caller
comparison, seven checked call operands and its cleanup table.

Test results: Two builds produced identical objects. One window, zero
raw-equal, one relocation-qualified, zero unmatched. Among 133 indexed
158-byte FDEs only this one matches outside the object relocation fields.
The coordinator handles repository-wide checks. No live PR queries.

Runtime logs: [Offline replay](offline.log), [compiler bytes](body.bin)
and [records](records.json) with hashes, target bytes, disassembly, xrefs,
raw differences, RELA, destinations, unwind bytes and unhinted control.

### Observations

All addresses are ELF VAs, ends exclusive. File offsets in .text are
VA minus 0x1000. Header lookup and PC-relative FDE decoding give
`0x11b3108` for the poll `[0x2e3cb60,0x2e3ed03)` and `0x106fddc`
for the helper `[0x16bff00,0x16bff9e)`. The poll references “Parse error”
at 0x2e3d5e7 and “Invalid request” at 0x2e3d8f4. At 0x2e3d638,
0x2e3d8c3, 0x2e3d942, 0x2e3ea39 and 0x2e3eb1e the poll passes stack
addresses in RDI and RSI and calls through GOT 0x64e21b8. Its RELATIVE
addend is 0x16bff00. This xref count is scoped to that poll.

| Call VA | Object field offset | Destination |
| --- | --- | --- |
| 0x16bff0e | 0x10 | 0x64e21c0 → 0x2f1cd60 MethodResponse::into_json |
| 0x16bff24 | 0x26 | 0x64df498 → 0x141e264 alloc raw_vec handle_error |
| 0x16bff31 | 0x33 | 0x64df480 → 0x6355830 _rjem_malloc |
| 0x16bff48 | 0x4a | 0x64df508 memcpy GLOB_DAT |
| 0x16bff56 and 0x16bff90 | 0x58 and 0x92 | 0x64df4a0 → 0x635de30 _rjem_sdallocx |
| 0x16bff99 | 0x9a | 0x63f0a50 _Unwind_Resume PLT → 0x64ee178 JUMP_SLOT |

## Implementation and comparison

[response.rs](response.rs) models the opaque by-value input with seven
words and the returned boxed raw JSON with Box<str>. The input passes
through unchanged. The pointer and length arrive in RAX and RDX. Zero
length skips allocation and selects pointer 1. A nonempty result gets a
fresh allocation, memcpy and sized release of the original. Output words
are length, new pointer, length, consistent with a String of exact capacity.
The sign-bit and null-allocation edges pass 0 and 1 respectively to
the common failure routine. The sign-bit edge is a compiler guard, with
no claim that a valid boxed string can reach it. The cleanup at 0x16bff85
releases the input and resumes unwinding.

The unplaced object matches 130/158 bytes, 130/130 outside six GOTPCREL
and one PLT32 fields, all four bytes with addend -4. Each must occupy a
decoded call operand. The verifier checks four disjoint registered helper
hashes and finds their unique RELATIVE GOT slots. It resolves the two
imports from dynamic symbol relocations and the PLT jump. Encoding each
distance from the end of the operand reproduces 158/158 bytes without
reading the target operands for placement. The 20 LSDA bytes at 0x190f9c
match, including the landing pad for offsets [0x21,0x2a). The object
frame program has four extra trailing DW_CFA_nop bytes.

The empirical cold_path hint on the representable-length arm controls
block ordering. Removing it yields a same-sized body with 84 differences
outside its own fields and a different LSDA. An exploratory scoped
to_owned ThinLTO probe also put the error block later. The verifier
rejects truncation, a shifted landing pad, a bit change at each byte,
each omitted relocation and swapped into_json and allocator destinations.

## Results and limitations

The ABI roles and names are inferences. The comparison does not recover
private response fields, prove exclusive ownership, identify the original
source expression or flags, rebuild the poll or callees, or establish
runtime behavior, full unwind identity or whole-component identity.
Next compare 0x22d0150, the error builder called at 0x2e3d626 and
0x2e3d930 just before two of the verified copy sites.
