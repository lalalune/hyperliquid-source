# RE-015 #3909 · Chain Debug in the download warning

Non-UI static proof for Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial checks on `9db3ecb8aeb997a60d0e196669550811521923cf`. Final replay on `886a18e522072e8485bf16217158338939291ca1`. Packet only.
The coordinator can refine existing foundation row `node115-fde-twin-14ce860`
to LimitedDisplay<&Chain> Debug in the download warning. No additional
membership, byte credit, shared code change or gate change.

## Question and prior uncertainty

The foundation FDE twins records and byte catalogue give 100/120 raw bytes
and 20 relocation bytes. The canonical held-stack adapter at 0x14ce560
points at 0x1534090. Its twin points at 0x14c2880. The existing RE-008
chainname-debug-forwarders and RE-015 chain-name-tables-data proofs identify
the latter's output. The twin record lists destinations but leaves equivalence
unverified. Which warning argument selects this specialization, and do the
other four destinations implement the same limiting adapter?

## Observations

On the fallthrough path in FDE 0x15a12e0, entry dl is saved at rsp+15.
After the two conditional branches, 0x15a142b takes its address into a
reference slot at rsp+0x120. The pair at rsp+0x40 and +0x48 contains that
slot's address and 0x14ce860. With argument base rsp+0x10 this is argument
3 counting from zero. The template at 0x43378f puts this argument between
`[chain: ` and `] @ [binary_index: `, followed by prev_downloaded_index.
The preceding message at 0x468a54 starts with "downloading new binary".
The call through 0x64e0ae8 resolves to 0x5c9b830 (std __print in the
RE-002 std census). The verifier checks branch boundaries, selected
instructions on this path, the template and the print edge.

The linked probe matches 103/120 raw bytes. All 100 bytes outside the
following four-byte fields match. No bytes are patched. The log contains
probe hex, raw difference offsets, ELF relocation types, symbols, addends
and decoded destinations. PC32 is checked against S+A+4 and GOTPCREL
against the slot's RELATIVE destination for these instruction endings.

| Offset | Node referent | Independent check |
|---|---|---|
| +26 | 0x14c2880 | Borrowed Debug, 39/47 raw, both table fields resolved. Lengths and four RELATIVE pointers yield Local, Sandbox, Testnet, Mainnet in order. |
| +38 | 0x63fa498 | Writer header (0,16,8), write_str 73/73 and write_char 251/251 raw. write_fmt 11/19 raw with two edges back to this vtable and the same write GOT slot. |
| +45 | 0x43b857 | Single argument template c0 00 |
| +61 | 0x64df6f0 | RELATIVE to core::fmt::write 0x1680500, 448/448 raw |
| +103 | 0x464cab | Five literal bytes `[...]` |

## Interpretation and limits

The warning formats a borrowed selector under a 10,000-byte budget.
On formatting failure the adapter returns the error. On success its
suffix path requires zero remaining budget. None of the four names alone
exhausts that budget. Type names are inferred. The path checks do not
prove all predecessors, runtime reachability, the complete download logic,
unwind equivalence or whole-binary identity. FDE records are read using
the index and checked against the target CIE encoding and PC ranges.

The assigned chain_debug workspace is an identity harness. Its app is a
link root. probe.rs uses the gc enum and the project's node115-base
limited_display adapter directly, with a separate diagnostic link root.
A plain object gave 116 bytes for the adapter. ThinLTO with just the
borrowed use gave a relative-offset name table. Retaining direct dyn
Debug as in the child app also produces the target pointer-table shape.
Only independently built Rust runs. No captured execution or live inputs.

## Replay from repository root

    p=research/work-items/RE-015-node115-nested-constants-041-proof
    python3 -B "$p/verify.py" > work/041-replay.log
    cmp "$p/offline.log" work/041-replay.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

verify.py invokes rustc +1.95.0 directly, checks all four probe outputs
and compares the ELF files. It rejects a changed stack displacement in a
copy of the warning body and swapped Local/Sandbox relocation destinations
in the parsed table. Two builds produced identical offline.log output.
Exact build layout can depend on the linker. make doctor passed. make verify
failed in verify_packets.py on a pre-existing digest mismatch for
src/exchange/src/perp_trade_limits.rs. The packet checks run independently.
