# RE-009 #3910 · Placement of two Rust formatting helpers used by Storage

For Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Both compiler functions now agree across **427 of 427 instruction bytes**.
This removes four remaining four-byte relocation masks from two existing
dependency records. It adds no windows or independent Storage bytes.

| Start | Existing owner | Previous raw | Placed raw | Compiler fields | Remaining masks |
| --- | --- | ---: | ---: | ---: | ---: |
| `0x141e3a0` | foundation / rust-alloc | 396/408 | 408/408 | 11 | 0 |
| `0x24a7c50` | abci / rust-core | 15/19 | 19/19 | 1 | 0 |

[comparison.json](comparison.json) records whole FDEs and function symbols,
both normalized frame comparisons, observed operands and comparisons for
each candidate in [prior.json](prior.json). The incoming references come
from [the existing review](../RE-009-i3910-storage-integration/edges.tsv).
Of 47 first-party references to `format_inner`, 43 call through the GOT
and four load a pointer. Fourteen LEAs take the address of the `&str`
Display shim. Eleven additional dependency calls use `format_inner`.
The verifier decodes all these references from their parent FDEs. They
describe addresses and instructions, with no execution counts.

## Compiler and separation of inputs

[probe.rs](probe.rs) uses ordinary Rust formatting with a dynamic Display
argument. Rust 1.95.0, release ThinLTO, overflow checks, one CGU and cached
`tikv-jemallocator` 0.6.1 produced the two original unlinked section
digests. The separate stock allocator build emits a 404-byte function
calling `malloc` and `free`. The Display section is unchanged. These
observations do not identify the original allocator package version.
[build.log](build.log) records one offline build and both variants'
object hashes. The retained [compiler export](compiler.json) contains
the extracted sections, symbols, original RELA and frame data.

This is an algorithmic holdout. Earlier work, including the separate
formatter path investigation, inspected linked code. The placement stage
receives just the compiler export and a redacted ELF. [verify.py](verify.py)
authenticates the input, fills both complete bodies before constructing
the image and removes both FDE entries from the search set. Repeating
with `00` and `cc` yields identical [predictions](predictions.json).
The release step alone loads the intact image and predecessors to score
the generated [bytes](placed.bin). No operand is carried over from
a previous candidate. The two start addresses and extents are given.

## Placement evidence

[predict.py](predict.py) uses the compiler's four-byte fields and
`S + A - P` with `A = -4`. Each function witness must agree across
a complete disjoint FDE outside its own compiler relocation fields,
including the normalized frame. The placement is conditional on the
observed local link relationships.

* The unique `from_utf8_lossy`, `finish_grow` and CString constructor
  matches give at least two distinct agreeing callers per allocator
  or unwind symbol. The unwind stub also jumps through the matching
  dynamic `_Unwind_Resume` relocation. Unique matches to `handle_error`,
  `fmt::write`, `unwrap_failed` and `Formatter::pad` each select one
  RELATIVE GOT slot. The last is `0x64df720 → 0x167fa70`.
* Only one of 207 candidate String tables has all four compiler method
  matches. The `write_fmt` method points back to `0x63f3d50` and the
  same `fmt::write` slot. The drop method uses the independently
  established deallocator. The adjacent Location at `0x63f3d80` is
  unique from the compiler path, line 655 and column 14.
* The 86-byte error message occurs 14 times. In the alloc object the
  non-mergeable, alignment-one sections `capacity overflow`, the
  message and `Error` occur in that order. Their 108-byte concatenation
  occurs once at `0x456d73`. The unique `capacity_overflow` function
  references the first literal. Its end sets the message address to
  `0x456d84`. Extending the group to include the preceding replacement
  character has **zero** hits, so adjacency is local to this group.
* Of 92 Debug-table candidates matching the method shape, 52 point to
  a formatter of `Error`. Only `0x63f3ca0` calls the method referencing
  the suffix at `0x456dda`. Independently, only that method ends within
  15 bytes before the aligned, unique `write_char` match. This checks
  the inferred local grouping from both ends.

The frame check covers range, CIE content, CFA, personality, LSDA and
types. The two raw matches do not prove recursive equality of the peer
functions, original source provenance, loader behavior or a whole ELF.
No data or unwind windows and no progress gate are claimed.

## Replay

Use Python 3.12 and Capstone 5.0.7 from the repository root. The
committed export supports static replay with no rebuild.

```sh
p=research/work-items/RE-009-i3910-format35
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -BO "$p/verify.py"
```

On Linux x86-64 with the locked dependencies cached, regenerate and
re-extract the two pairs of independent post-ThinLTO objects.

```sh
scratch=$(mktemp -d)
nice -n 17 bash "$p/build.sh" "$scratch"
python3 -BO "$p/verify.py" --objects "$scratch"
```

[offline.log](offline.log) records both runs against the staging tree
selected with `--root`. The object-backed run also checked the live
predecessors with `--propose` and saved a separate proposal. Negative
controls reject swapped methods, altered and duplicated literals, an
offset source path, a missing GOT slot, all 12 single-displacement errors
and one bit flip at every output byte. Four changes hidden by the old
masks fail raw comparison. Neither the probe nor captured node ran.
