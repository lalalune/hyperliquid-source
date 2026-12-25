# RE-011 · #3922 · Archive poll and cleanup placement

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
At `b796ac147b2f6bf74a207912dc972869861e0ea7`, five existing
evm-rpc, storage and Rust core comparisons still had 38 masked fields.
Can the compiler contributions from [#3922 A](../RE-011-node115-i3922-step2-a/README.md)
be placed with all five code, two table, three LSDA and five FDE spans
withheld at once?

## Evidence

- Change types: non-ui
- Proof of change: [Records](records.json) retain raw and placed inputs,
  historical source identities, every field and the rejected point FDE.
  [placed.bin](placed.bin) contains only complete equal contributions.
- Test results: [Static replay](offline.log) checks all 2,797 withheld
  bytes with two different fill values. No captured executable ran.
- Runtime logs: [offline.log](offline.log) records the offline comparison.
  The [probe build log](../RE-011-node115-i3922-step2-a/offline.log)
  belongs to the Rust source packet.

From the checkout root with Python 3.14, run

```sh
set -eu
p=research/work-items/RE-011-node115-i3922-archive-placements
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
```

The verifier pins A's records, controls and witnesses by SHA-256. Use A's
replay to regenerate its compiler inputs. This follow-up consumes those
records and independently places the contributions. It requires neither
a particular registry order nor a historical Git checkout.

## Existing code

| VA | Rust role | Unplaced equal | Prior equal | Placed equal | Fields |
|---|---|---:|---:|---:|---:|
| 0x2a0bf50 | block selector | 821 | 821 | 894 | 19 |
| 0x2a191e0 | point poll | 857 | 909 | 967 | 28 |
| 0x29e6c90 | point future drop | 207 | 227 | 235 | 7 |
| 0x29ec2f0 | background future drop | 87 | 91 | 95 | 2 |
| 0x29f5570 | reader drop | 42 | 46 | 50 | 2 |
| Total | | 2,014 | 2,094 | 2,241 | 58 |

The placer receives object fields, symbol names and addends. It has
no input for the old instruction displacements. As in A, helper VAs
are hypotheses from the historical witnesses. The loader verifies the
helper digests, resolves unique RELATIVE GOT slots and uses dynamic
symbols and the PLT jump for memcpy and _Unwind_Resume. Locations follow
literal content and the RELATIVE addend. Three LEAs in the separate
range poll distinguish the duplicate base/src/lu.rs locations. The same
reader code also works at 0x3d545e0. Its substitution as the point poll
cleanup destination fails. The private type name remains uncertain.

The four-byte PC32, PLT32 and GOTPCREL fields use S + A − P.
The previous 152 masked bytes are now compared without masks, adding
147 agreeing bytes and zero new code intervals. The five whole functions
were built in two probes. The separate selector retains its opaque fetch
child. The combined selector still measures 915 vs 894 bytes and the
local Arc drop measures 233 vs 235. Neither earns additional coverage.

## File-backed data

| Owner | PC32 table contribution | LSDA | FDE |
|---|---|---|---|
| 0x2a0bf50 | 0x6012a4 + 40 | 0x24ec60 + 64 | 0x11695cc + 84 |
| 0x2a191e0 | 0x6012fc + 32 | 0x2502f8 + 84 | 0x116b1dc excluded |
| 0x29e6c90 | | 0x24c408 + 24 | 0x11649b0 + 72 |
| 0x29ec2f0 | | | 0xd76f40 + 40 |
| 0x29f5570 | | | 0xd779dc + 32 |

For the selector the disjoint dispatches at 0x2a0b99a and 0x2a0c2ee
load 0x601294 and 0x6012cc. For the point poll, 0x2a0e81e and 0x2a1994e
load 0x6012ec and 0x60131c. The layout hypothesis is a four-cell table
at each lower bound, followed by the complete compiler contribution
ending at the next independent dispatch table. Both predicted lengths
agree. The verifier reconstructs each addend from the compiler arm
expression in A, reversing the second dispatch's +16 bias. It fills all
18 PC32 cells without reading the two owner polls or their tables.

The authenticated .eh_frame_hdr gives FDE addresses. Adjacent FDEs
bound each extent and independently agree on the CIE, either 0x103d604
or 0xca6ed8. The preceding FDE of each LSDA owner points to a typed
LSDA with a negative filter. Its type base, zero terminator and
four-byte alignment predict the next contribution's start. The following
FDE's LSDA provides an upper bound. This selects 0x24c408 even though
the same 24 bytes recur at 0x24c42c. No placement uses an owner's own
FDE pointer. The verifier places each CIE distance and PC-relative code
and LSDA field from those independent bounds. It compares the whole
compiler LSDA, which has no relocations.

The point poll FDE is 88 bytes against 84. The length word differs
and the compiler emitted four more trailing DW_CFA_nop bytes. Its
complete unequal result is retained without alignment credit. The other
four FDEs, three LSDAs and two tables contribute 472 exact data bytes
with zero masks. No CIE, helper identity, dynamic task behavior,
whole-module equivalence or acceptance gate follows from this result.

The replay strips observed destinations from the placement input,
replaces reads of all 15 target intervals with 0xcc and then zero,
and requires both placements to agree before comparing to the original.
It rejects each omitted or displaced placed field, every low-bit change
in the 2,713 accepted bytes, changed extents and A's 14 alternate calls
or data references. The neighboring layouts and historical role
assignments remain explicit assumptions.
