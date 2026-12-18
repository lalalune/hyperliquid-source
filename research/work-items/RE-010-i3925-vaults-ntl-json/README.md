# RE-010 #3925 | Typed JSON amount readers in vaults

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 9dc9ce8a82. Can typed readers replace the u64 layout stand-ins
in Ownership.b (alias basis) and ParentVaultState.mptc and ptc while
reproducing the nested reader, visitor and formatter? Static only.

## Reproduce

Run at the repository root on Linux x86-64 with fresh work directories.
Python 3.12, pyelftools 0.33, Capstone 5 and the locked local sources
from the RE-002 JSON struct readers and RE-004 private quantity visitors.
Only unlinked Rust objects are inspected. Neither target nor probe runs.

```sh
set -eu
p=research/work-items/RE-010-i3925-vaults-ntl-json
(cd "$p" && sha256sum -c MANIFEST.sha256)
r=research/work-items/RE-002-node115-elf-rmp-message-readers
for d in work/v29rmp-a work/v29rmp-b; do
    CARGO_BUILD_JOBS=4 bash "$r/build.sh" "$d"
done
python3 -B "$r/replay.py" work/v29rmp-a work/v29rmp-b
for d in work/v29ntlf work/v29ntlg; do
    bash "$p/build.sh" "$d"
    python3 "$p/check.py" "$d"
done
```

Use --write after the build directory to regenerate records.json. Both
fresh pairs reproduced this file. It contains half-open target extents,
FDE addresses, original body hashes, raw equal counts, ELF fields
(offset, kind, addend), call sites, masked hits and placed frame bytes.
offline.log gives one run. Its first four lines after the version end
with raw equal bytes in the amount reader. No window, dependency or gate credit is requested.

## Observations

Each row follows every compiled Ntl or UsdcNtl deserialize relocation from the
named reader to its actual call destination. The four destinations
have complete .text FDEs and the same sizes as the STT_FUNCs.

| Struct reader | Calls | Amount reader | Raw | visit_seq | Expected table |
|---|---|---|---:|---|---|
| Ownership 0x1ea8510 | 0x1ea874a 0x1ea8a8e | 0x25decf0..0x25df2f8 | 1394/1544 | 0x2d11d20 | 0x644f878 |
| ParentVaultState 0x1f64650 | 0x1f647f5 0x1f64886 0x1f64b2e 0x1f64b51 | 0x25e0210..0x25e0818 | 1394/1544 | 0x2d11630 | 0x644f858 |
| Ownership 0x402c950 | 0x402cb8b 0x402cede | 0x46a6d80..0x46a738e | 1397/1550 | 0x41fb610 | 0x6482d38 |
| ParentVaultState 0x3ff2cc0 | 0x3ff2e55 0x3ff2f04 0x3ff31ab 0x3ff31ce | 0x46a8910..0x46a8f1e | 1396/1550 | 0x41fb550 | 0x6482a98 |

The reader calls the 182-byte sequence visitor at +296 and a 62-byte
negative i64 handler at +536. The first two share 0x2d11460 and the
others 0x41fb070. The reader's +752 and +1091 displacement fields and
the visitor's +152 field select one table per row. Its first words are
0, 0, 1. The object's absolute relocation at +24 targets Expected::fmt.
The ELF relative relocation resolves to 0x2d4a440 or 0x4229540. Both
141-byte functions reference 0x439d67 at displacement +37. The probe
emits the same 19 bytes for u64, one argument, and " for NtlPriv".

Mask only four-byte R_X86_64_PC32, PLT32 and GOTPCREL fields from the
objects. All other bytes match for each complete body. The 40 fields
per amount reader stay unresolved as a group. Flip bit zero at offset
zero outside every mask to check rejection. Under these masks the first
reader matches nine sites and the second five. In particular 0x46a8200
also passes the second code check, yet its formatter references
" for BigNtlPriv". Thus matching instructions alone cannot identify the
quantity. The shared handlers and formatters each count once per region.

For each amount reader the placed CIE and 88-byte LSDA match in full.
Place the CIE reference, start PC and LSDA displacement in the FDE.
The second pair matches exactly. The first pair's source FDE length
word is 64 versus 60 and has four trailing DW_CFA_nop bytes. Compare
bytes 4..64 and verify the extra padding separately.

## Interpretation and limits

Use the licensed unsigned_qty macro with a named empty suffix. The
literal empty argument folded to a plain string with a 139-byte
formatter in the initial control. To repeat that control omit the
SUFFIX substitution from build.sh and inspect the formatter symbol.
The first probe keeps two users of io::Error drop glue in the quantity
module. The second takes the drop function's address there. These are
code generation choices. Two isolated derived wrapper modules without
those users initially gave a 1374-byte helper in both areas.

## Cross-check against MessagePack

The prior RE-002-node115-elf-rmp-message-readers models 2474 and 2467
carry PC-relative newtype names. Check the six complete FDE body hashes
and all 18 references again in the ELF. The two fields at displacements
627 and 4262 in each Ownership reader (0x1c46fa0, 0x332a1f0, 0x4bc4210)
address Ntl strings at 0x5f1876, 0x7db4bb and 0x91b7bd respectively.
ParentVaultState (0x1935380, 0x31a1270, 0x4903120) uses UsdcNtl at
0x5f209b, 0x7db4cd and 0x91bfdb, via fields 579, 1998, 2113 and 2162.
Two fresh locked offline MessagePack builds reproduced the previous
models and bodies. See rmp.log for the compact replay result, including
unrelated readers from that packet. Its six relevant windows span
30,477 bytes with 28,633 raw equal before placement and 474 relocation
fields. They already belong to the prior packet.

These observations support Ntl for b and UsdcNtl for mptc and ptc.
Use the unsigned visitor in two modules with distinct public newtypes,
each wrapping a private NtlPriv. A control sharing one private type
across two derived wrappers yielded 1584 and 1590-byte inner helpers
and missed the struct readers. A single wrapper shared by all seven
uses per build matched the instructions but lacked distinct symbols.
The final probe replaces all seven stand-ins and independently binds
the two symbols and their separate Expected tables in each build.

The compared machine code supports the unsigned visitor with checked
i64 conversion and sequence input. Exact source type identities,
financial meaning, invariants, other users, full placement, residual
helper calls, subordinate unwind and whole-component identity remain
open. No execution or behavioral equivalence is claimed.
