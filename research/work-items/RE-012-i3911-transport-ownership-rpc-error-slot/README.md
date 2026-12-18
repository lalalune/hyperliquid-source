# RE-012 #3911: RPC body-error slot-zero ownership

Component: transport. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference: `b659f4b9efc79b7f76fd80ae79360d08b696bdea`, coordinator w10.
Static observations plus a bounded ownership inference. No gate change.

## Missing relationship resolved

The current `RE-012-i3911-b-rpc-alert/edges.tsv` leaves call `0x5ab5a7e`
as “dynamic slot zero (unresolved)”. The TCP stream packet binds the error
method table, and `RE-002-node115-tcp-io-error-drop-link` reconstructs its
101-byte destructor, but neither composes the RPC body's result, timing
exception interval and dynamic call. The codec-unwind packet studies different
landing pads. This packet adds that composition, not another destructor match.
The catalogue still records the complete RPC poll as an extent mismatch;
the four small callees have existing comparisons. Seed-candidates contains no
inferred address seeds. Neither record supplies the proof below.

## Observations

All addresses are ELF VAs; each selected excerpt's actual file offset and raw
instructions are in `observations.json`. Five actual FDEs are decoded in full
for instruction boundaries, with only seven selected excerpts retained:

| Role in this chain | FDE range, exclusive end |
| --- | --- |
| RPC poll | `0x5ab4390..0x5ab5b4d` |
| Inner exact read | `0x5ab3a50..0x5ab3b81` |
| Error conversion | `0x4ece740..0x4ece7a4` |
| Error allocation/header constructor | `0x4ece680..0x4ece712` |
| Slot-zero destructor | `0x4ecdcc0..0x4ecdd25` |

The exact-read error arm calls `0x4ece740`, which passes its result through
from `0x4ece680`. The latter allocates 0x40 bytes and copies a header containing
`0x649e4d8` to the first word of the returned allocation. Its input error word
is stored at +0x38. Table slot zero has a **zero unrelocated file word** and
an ELF R_X86_64_RELATIVE addend of `0x4ecdcc0`. The relocation, not the raw
zero word, establishes the loaded-image destination. A first development
assertion expecting a pre-relocated word failed and was corrected accordingly.

At `0x5ab3b09..0x5ab3b15` the read returns the allocation in RDX and tag 1
in EAX. The caller at `0x5ab53f8` saves those values into RBP and R14.
Success is tag 0; pending is tag 2 before the caller's timeout poll.
The timeout result becomes 2 or 3. The bounded normal CFG starting at
`0x5ab542f` has 13 syntactic paths across those four tags (including both
reference-count release arms). All paths preserve RBP and R14:

- Tags 0 and 1 reach the timing interval starting at `0x5ab54df`.
- Tag 2 selects the formatted timeout constructor, then jumps to `0x5ab551c`.
- Tag 3 exits through the pending path at `0x5ab5846`.

The only LSDA row entering `0x5ab5a6f` covers
`[0x5ab54df,0x5ab551c)` with cleanup action zero. It contains the complete
clock call at `0x5ab54e4` and subtraction call at `0x5ab5517`. Neither the
interval nor the preceding bounded CFG overwrites the saved owner registers.
At its landing pad, tag zero skips the indirect call. For tag one,
`0x5ab5a77` loads the object's first word, RBP is passed unchanged as RDI,
and `0x5ab5a7e` calls slot zero: **`0x4ecdcc0`**.

## Inference and assumptions

For this read-result path the pending I/O error is destroyed if timing throws.
The dynamic call is not the timeout error destructor: timeout construction
bypasses the relevant interval. Callee-saved register preservation follows the
x86-64 SysV ABI. Calls are treated as opaque ABI edges; the checker neither
executes nor emulates them. Read tags and the constructor/header transfers
are instruction observations. Rust names and ownership language use the
existing independently reconstructed callee attribution.

This is a path-conditioned resolution, not a closed-world proof over every
computed entry into the entire coroutine. The other dynamic call at
`0x5ab5016`, full switch-table closure, all transitive helper behavior and
exception behavior inside the destructor remain outside this packet.

## Reproduce and controls

From repository root on Linux, with installed Python, Capstone and pyelftools:

```sh
p=research/work-items/RE-012-i3911-transport-ownership-rpc-error-slot
python3 -B "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --check
```

No required arguments; `--record` explicitly refreshes this packet's observations.
The replay authenticates the full input, checks five FDE extents, decodes the
constructor/return/owner chain and bounded CFG, validates the table relocation,
and checks the unique half-open LSDA interval and instruction boundaries.
Eight in-memory corruptions deliberately bypass the digest gate and must fail:
error tag, saved-owner register, timeout branch, cleanup guard, dynamic slot,
object header store, relocation addend, and LSDA interval end shortened by one
byte (which excludes the last byte of the subtraction call).
All original code remains untouched. The parser is reused from the existing
MIT LSDA packet; parser/tool versions and hashes appear in `validation.txt`.

## Results and limitations

`make doctor` passed. Required `make verify` failed on the pre-existing packet
file digest mismatch `src/clearinghouse/src/margin_tiers.rs`, after input
hashes/signatures and imported-source checks passed. This packet does not
repair or bypass that failure. `make reproduce` passed. Focused replay passed
13 CFG paths and eight rejected corruptions; the manifest and whitespace
checks passed. Exact commands and compact raw output are in `validation.txt`.
Coordinator owns full-suite/catalogue validation.

No new Rust implementation or build, machine-code comparison, operand masks,
matched-byte credit, target execution, or full caller identity is claimed.
The denominator of 13 counts only enumerated paths in the selected tag-dispatch
slice, not functions or coverage. No whole-ELF or transitive relocation closure.
Next question: apply the established result/owner/LSDA separation to the
unmatched Rust RPC poll candidate and compare its full extent without masks
that erase helper identity.
