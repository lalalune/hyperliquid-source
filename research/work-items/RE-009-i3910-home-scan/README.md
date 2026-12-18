# RE-009 #3910 · DbHome checkpoint scan and exact-height selectors

Storage, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base a6aa903a14. All addresses are ELF VAs with exclusive ends. Static only.

## Result

The same Rust scan reproduces the vector-returning FDE and, inlined into
the exact-height selector, two further FDEs. These are the three db_home.rs
residuals in the [storage audit](../RE-009-i3910-storage-owner-audit/README.md).
Three disjoint ranges cover 9,894 bytes. Two distinct unlinked bodies occupy
6,427 bytes. Each selector uses the same offset 2,960 in bodies.bin.

| Range | Raw agreement | Outside ELF RELA | PC32 / PLT32 / GOTPCREL | FDE | LSDA VA and bytes |
|---|---:|---:|---:|---|---|
| 0x4468e30..0x44699c0 | 2632/2960 | 2624/2624 | 34 / 14 / 36 | 0x12a4d08 | 0x33a71c, 160 |
| 0x25d3f20..0x25d4cab | 3069/3467 | 3059/3059 | 44 / 14 / 44 | 0x1121fd4 | 0x228560, 204 |
| 0x59ffa30..0x5a007bb | 3137/3467 | 3059/3059 | 44 / 14 / 44 | 0x13a0944 | 0x3e3190, 204 |

All three comparisons are relocation-qualified. None is raw-equal. The
[prior fixture](../RE-009-node115-checkpoint-scan-errors/README.md)
measured 2,844 bytes for the vector scan. It used plain nested formatting
and an empty slice for the suffix. This MIT adaptation uses the repository's
LimitedDisplay, a separate inline home formatter, an inline borrowed-str
marker test, and an optional suffix passed as None. It returns the empty
diagnostic and successful vector in opposite arms of the final expression.
The row growth operation also occurs in the library target. The function
pointers retained in main let rustc emit an addressable scanner, marker
builder and selector without executing them. The exact build retains only
the selector, marker builder and row push, with the scan forced inline.
These are sufficient compilation contexts. The original source spelling,
inlining attributes and workspace are unknown.

## Observations and interpretation

* Linear decoding from enclosing FDE starts confirms calls at 0x38c42bb,
  0x38c5217, 0x38c5908, 0x3915d6d and 0x4468c51 to the vector scan.
  0x2add106 and 0x2cc15de call the first inline copy. 0x5646a27 calls the
  second. Each scan decodes completely (646, 762 and 762 instructions).
  The outlined build also reproduces the 518-byte selector at 0x4468c20
  and its PLT32 reference at +0x32 to this scan. This existing window earns
  no extra credit. Its extent rules it out for either inline range.
* All three use db/src/db_home.rs line 21 column 24 for directory listing.
  The caller passes the cloned set, directory and a zero in R8 to 0x15623e0
  via 0x64e1208. None explains the missing sixth argument. The scanner
  reverses the paths, parses the last slash component as a u64, checks
  CHECKPOINT_COMPLETE before the EVM fallback through 0x1696b90 and
  borrows rejected paths. The success row contains an owned String and
  the height at +24. The inline forms consume those rows with a first
  matching height search. The [earlier selector comparison](../RE-009-node115-checkpoint-scan-errors/inline-scan-pairs/README.md)
  establishes the 391 differing target bytes. Here 79 compiler references
  resolve to the same VA and 23 to different VAs across the two copies.
* The verifier reads each four-byte operand from the compiler's relocation
  section. It checks the decoded E8 and RIP operand sets, repeated symbol
  bindings, stable target destinations and dynamic slots, six templates
  (154 bytes per build), three Locations, and the Once table header and
  pointers. The +20 addend relative to 0x64f01c0 reaches the state at
  +24 after accounting for the instruction end. Other addends are -4.
  The recorded target destinations are observations. No operand is copied
  into the compiler output. All internal control transfers stay unmasked.
* The shared CIE at 0x103d604 agrees outside its personality field.
  The personality slot 0x64efa28 resolves to 0x5cad7b0. All FDE lengths,
  ranges and CFI streams agree after resolving body, CIE and LSDA references.
  The full compiler exception sections match at the listed destinations.
  Shifted tables, shifted or truncated bodies and one bit flipped in each
  target byte fail the combined comparison against code and recorded bindings.

## Evidence

Change types: non-ui

Test results: Two fresh offline trees per mode produced matching records
and bodies. Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, rustc 1.95.0
(59807616e, LLVM 22.1.2). Run from repository root with an offline Cargo
cache and unused work/checkpoint13-{scan,exact}-{a,b} directories.

```sh
d=research/work-items/RE-009-i3910-home-scan
for t in a b; do
  for mode in scan exact; do bash "$d/build.sh" "$t" "$mode"; done
  python3 -B "$d/census.py" "$t" >"work/home13-$t.log"
  cmp "work/home13-$t.log" "$d/offline.log"
done
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

Proof of change: build.sh reuses the locked checkpoint-scan package,
adjusting relative paths under work/. Both modes use release ThinLTO,
overflow checks and save-temps. The parent Cargo.lock SHA-256 is
`94a39b849ae392a5c159d6f0ca74d8a2ee3e9d59627ddee4a704761af26e76ae`.
To register on a clean base run `python3 -B "$d/census.py" a --register`
and `make catalogue`. The storage shard owns the three ranges.

Runtime logs: [offline.log](offline.log), [census.json](census.json) and
[bodies.bin](bodies.bin) preserve hashes, compiler bytes, raw differences,
field metadata, target bindings, unwind records and controls. Only local
compilation and static parsing were used for this comparison.

No gate change. The helpers in paths.rs model the calls for code generation.
Their internals, source Location identity, Once implementation, downstream
vtables, filesystem races, checkpoint payloads and whole-image placement
remain open. The distinct diagnostic callees ultimately diverge at 0x29e1900
and 0x4e4e1f0. Next compare the owned database open at 0x57c6530.
