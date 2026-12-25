# RE-002 #11390 · Default alignment in two Rust core padding paths

Foundation dependency rust-core. Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ffb3db519ab945482788497aa9061857bf396a89. All addresses are ELF VAs.

## Evidence

Change types: non-ui

Test results: Two identical offline comparisons using Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33, GNU ar 2.42, Rust 1.95.0 Linux x86-64
59807616e1fa2540724bfbac14d7976d7e4a3860 (MIT OR Apache-2.0). From root

    set -o pipefail
    p=research/work-items/RE-002-node115-i11390-a/padding-dispatch
    python3 -B "$p/compare.py" | cmp - "$p/offline.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.log gives input identity, object/target bytes,
target hashes, relocation destinations and decoded dispatch. Replay
requires identical ../slice-diagnostics-frames output including its
transitive published libcore object check. No new build or node execution.

Proof of change: the preceding packet stopped at GOT slots 0x64dfa00
and 0x64df720. Following those slots reveals different defaults even
though selectors 0 through 2 perform the same operations.

| Selector | Integral target | String target | EAX at join (integral / string) |
|---|---|---|---|
| 0 | 0x167edfe | 0x167fddc | 0 / 0 |
| 1 | 0x167ed69 | 0x167fe01 | EDX / EDX |
| 2 | 0x167ee02 | 0x167fe05 | unsigned DX >> 1 / unsigned DX >> 1 |
| 3 | 0x167ed69 | 0x167fddc | EDX / 0 |

Bits 29–30 select a signed i32 relative to 0x46d76c or 0x46d78c.
Both complete tables are predicted from the object's eight PC32
relocations using body VA + addend minus field VA. Raw 0/32, placed
32/32. All destinations are instruction starts. The two-instruction
arms converge at 0x167ee07 and 0x167fe0a respectively. Interpreting
EAX as leading padding gives right alignment for default integers and
left for default strings. Center truncates odd counts toward zero.

## Implementation and comparison

| FDE extent | Body | Raw / placed | FDE raw / placed |
|---|---|---:|---:|
| 0x167e9d0..0x167eec1 | pad_integral | 1243 / 1265 | 46 / 52 |
| 0x167fa70..0x167fe99 | pad | 1049 / 1065 | 46 / 52 |
| 0x1681020..0x16815d8 | do_count_chars | 1445 / 1464 | 54 / 60 |
| 0x1686260..0x16862b4 | write_prefix | 84 / 84 | 42 / 48 |

3,821/3,878 raw, all equal after 16 PC-relative fields (destination
or GOT slot minus field VA minus four). No masks. CIE pointer and
initial PC placement gives 212/212 frame bytes. Both routines reference
the same character counter via 0x64e1ee0. Seven input vector entries
reduce to three distinct 16-byte target constants. Three direct calls
reach write_prefix. Swapping table entries 0 and 1 fails for each table.
Single-byte mutations across every compared stream fail equality.

## Results and limitations

These four node115-std windows already exist. Retain the table and
control-flow evidence without duplicate text or gate credit. Dynamic
writer calls remain unbound. Next trace the concrete writer slots used
by write_prefix in a caller with a statically known formatting sink.
