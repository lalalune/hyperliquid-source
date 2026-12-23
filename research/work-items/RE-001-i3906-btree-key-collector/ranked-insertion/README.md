# RE-001 #3906 — Does the selected batch fold actually call ranked insertion?

Foundation utilities, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference and working base ed7c5833411ba9da7436e5bfc359aa2d2780c215.
Only this MIT packet changes. The existing hashbrown comparison at
0x3d3a190 left the insertion destination masked. This replay requires the
same build to produce all four bodies with matching symbol references.

## Reproduce

From the repository root with work/ present, Python 3.12.3, Capstone
5.0.7, readelf 2.42 and rustc 1.95.0 (59807616e) run

    d=research/work-items/RE-001-i3906-btree-key-collector/ranked-insertion
    python3 "$d/replay.py" | diff -u "$d/offline.log" -
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Use --emit for records.json. It includes exact flags, combined Rust
digest, unplaced bytes, targets, readelf frames, ordered relocation
records and destinations. No Cargo dependencies. Only the local Rust
ordering test runs. Captured code remains static.

## Evidence

The call at ELF VA 0x457c85b enters the following complete FDE chain.
At 0x3d3a1da the copied 32-byte row goes to insert, which compares the
score and then 20 bytes via memcmp at 0x3900fb3. The absent-key path
calls at 0x390103f. The nonempty-tree insertion calls at 0x37064b5.
Each of those three direct calls has a PLT32 relocation naming exactly
the next compiled symbol. Each target displacement resolves to that
next FDE. No inference from neighboring starts.

| VA | Rust operation | raw equal | placed | fields |
| --- | --- | ---: | ---: | ---: |
| 0x3d3a190 | fill | 145 | 161/161 | 4 |
| 0x3900ef0 | BTreeMap insert | 369 | 377/377 | 2 |
| 0x3706460 | vacant insert_entry | 261 | 285/285 | 6 |
| 0x350d3c0 | insert_recursing | 2339 | 2499/2499 | 40 |

## Implementation and comparison

Replay assembles the parent allocator, selection-order/selection.rs
and batch-unwind/batch.rs. It allows add to inline and builds with 16
codegen units. The former 174-byte fill now emits a shared epilogue and
normal deallocation call. Testing the clear sign bit first preserves
the score key and removes 67 non-relocation differences from insert.
The negative-first result is retained. The Rust test covers empty and
duplicate batches, signed zeros, NaN encodings and all tie bytes.
Two independent object builds agree. Every placed byte fails on low-bit
corruption. Only the 52 recorded four-byte fields use S-4-P for PLT32,
GOTPCREL or PC32. GOT slots and resume PLT binding are checked against
dynamic relocations. Anonymous data destinations are pinned by site,
with no claim of matching their contents.

## Results and limitations

Four relocation-qualified, zero raw-equal, zero unmatched in this chain.
These dependency windows already have registrations. Controller should
associate the ranked insertion edge with the existing fold as an
alternative specialization, without adding bytes. No gate requested.
The producer is external, outer collector still unmatched, and external
helper bodies, exceptional data, unwind equality and whole ELF remain open.
Next resolve the producer result temporary at 0x457c7b3.
