# RE-001 #3906 · Four 48-byte text row constructors

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 08da7a1a5a. Static only. Can the two optional-text builders
be separated from two equal-length neighbours without relying on the
masked builder bytes?

## Observations

The callers are duplicate-key map readers. The sequence calls below
enter four distinct complete 435-byte FDEs. Each builder shrinks a
deque for at most 64 rows and collects a tree above 64. The sort splits
at 21. Adjacent rows have a stride of 48 bytes. The equality loop compares
lengths and calls bcmp on equal lengths. The duplicate path drops the rows,
releases the allocation if present and returns the alternate discriminant.

| ELF VA extent | Visitor → call | Element cleanup | Guard at +0x42 | Raw equal |
|---|---|---|---|---:|
| [0x2da67e0, 0x2da6993) | 0x27fac30 → 0x27fae06 | 0x2326a80 | JLE | 389 |
| [0x2dac210, 0x2dac3c3) | 0x27d2b50 → 0x27d2cec | 0x2328340 | JE | 390 |
| [0x2dacee0, 0x2dad093) | 0x27dd250 → 0x27dd426 | 0x2326a80 | JLE | 389 |
| [0x2dae450, 0x2dae603) | 0x2804040 → 0x28041dc | 0x2326d60 | JE | 389 |

The signed guard skips negative and zero second capacities. The unsigned
storage model for an ordinary string skips zero only. At INT64_MIN
the two paths diverge. This agrees with independent option readers from
RE-001-node115-vote-string-options-27dd250. MessagePack paths through
0x2818590 and 0x27f8dd0 agree on the same builder pairing. The other
two visitors call 0x1b59af0 and 0x1abcd10, both reaching 0x1b8ddb0.

## Reconstruction and limits

The MIT wave5 SmallMap implementation supplies the sort and the two
storage forms. build.sh takes a temporary copy without the decoder
and uses array_windows for adjacent pairs. src/rows.rs instantiates
four distinct types and exposes release of the same row vectors.
These roots keep the vector cleanup out of the builder's landing pad.
Without the release roots several builds measured 473 bytes. With
the system allocator a six-unit trial measured 438 and passed 8 to
deallocation where the target passes 0. The locked tikv jemallocator
restores the call to sdallocx. The six-unit local ThinLTO build
reproduces all four instances together.

Four STT_FUNC symbols have one unrelocated text hash. The checker
requires distinct symbols and distinct target destinations for tree
construction, driftsort and deque cleanup. Each linked vector is
checked against the caller-specific destinations in builders.py.
The two optional instances have different source symbols for some
operations shared in the target. Their independently compared helper
bodies agree outside fields. The Text wrapper names are arbitrary
within the optional and plain groups. Reversing those names is not
distinguishable here. This is layout evidence only.

- 1,557/1,740 raw, 1,548/1,548 outside 48 four-byte PLT32 and GOTPCREL
  fields with addend -4. Four distinct target hashes. No raw body match.
- Deque shrink, insertion sort, element drop, vector and deque cleanup
  all qualify separately for each instance. Tree construction is
  722/375 bytes and driftsort is 283/277 compiled/target. No helper
  credit. Allocator and panic implementations, deeper callees, other
  data, original types, global linking and ELF identity remain open.
- The checks resolve bcmp and unwind imports, fixed slots and sort
  referents. They compare CIE, CFI and 176 LSDA bytes with separate
  address fields and trailing CFI alignment. All eight shifted ranges
  fail. Each of 1,740 single-byte low-bit flips fails text or destination
  checks. All 12 other-body substitutions pass masking and fail the
  expected destination vector.

No acceptance gate change. Next compare the two tree construction
paths at 0x23a5680 and 0x23b07e0 against a separate collect root.

## Replay

Linux x86-64, rustc 1.95.0, GNU c++filt, Python 3 with assertions,
Capstone and pyelftools. Run at repository root. build.sh builds the
locked RE-008-alt-vote-trackers harness offline for its allocator rlib.
No captured or generated executable runs. check.sh uses two fresh roots
and requires both comparisons to reproduce the saved files and log.

```sh
p=research/work-items/RE-001-node115-text-builders-2dacee0
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/check.sh" > work/text-builders.log
cmp "$p/offline.log" work/text-builders.log
python3 tools/byte_window_overlaps.py
```

Initial capture used `python3 -B "$p/builders.py" "$root/1" --write`.
Registration uses RE-008-alt-state-decoders/census.py with
`--packet "$p" --register` followed by make catalogue.
