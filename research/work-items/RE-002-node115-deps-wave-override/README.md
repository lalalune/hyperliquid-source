# RE-002 #3929 · Hyper fork connector override selection

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question from the private-forks patch analysis packet — what triggers the
duplicate URL panic, and what is retained after the first match?

## Observations

* The complete 5,385-byte FDE at `0x2e7c100` references the format at
  `0x44be0e` and the relocated Location at `0x645a110` pointing to
  `z_forks/hyper-fork/src/client/connect/http.rs:494:21`. It sets the output
  tag to 2. At connector +0x20 the tag must equal 1. Root, height and count
  are at +0x28, +0x30 and +0x38. Input pointer and length come from the
  second argument at +8 and +16.
* Traversal follows children at +0x278 and uses parent, edge index and node
  length at +0x160, +0x270 and +0x272. A key occupies 24 bytes starting at
  +0x168, with pointer and length at +0x170 and +0x178. Values use stride
  32. The iterator descends left before scanning and climbs parent links.
* Empty keys branch directly to the hit block. Longer keys skip. Equal
  lengths use the bcmp slot at `0x64df9f8`. A one-byte key scans interior
  offsets at `0x2e7c410`. The short search has six calls to `0x2e7c000`
  and a length cutoff of 33 before the longer search.
* At `0x2e7ceb0` a nonzero previous pointer branches to `0x2e7d3e7`
  before loading the new value. The first hit stores the key pointer and
  copies both 16-byte halves into the stack slot at +0x1a0. The panic
  formats the previously matched optional key, current key and optional
  collection in that order. The three callbacks are at `0x2e7ed70`,
  `0x2e97b10` and `0x2e7ec10`. Each optional formatter delegates twice
  to its own Debug helper.

## Interpretation and limits

`select.rs` independently models a case-sensitive substring search over
`Option<BTreeMap<String, SocketAddr>>`. A repeated occurrence of a single
key counts once. Two distinct matching keys panic even for equal addresses.
Layout, traversal, search and six compatible compiler bodies support this
model. Exact source types, the distinction between host and full URL,
DNS precedence, downstream connection behavior and the full private diff
remain open. The standalone selector omits the surrounding connector and
gets no byte credit. Passing an extra reference for the collection in
an exploratory build produced a 347-byte callback, outside the 344-byte FDE.

## Reproduction and accounting

From the repository root run `bash research/work-items/RE-002-node115-deps-wave-override/build.sh`.
This runs five offline release tests and compares two fresh ThinLTO
object builds against `compiler.json` using pyelftools 0.33. Rust 1.95.0
sysroot code retains the Rust MIT/Apache-2.0 terms. The probe is MIT.
`offline.log` omits the absolute compilation path. For static replay use
`python3 -B research/work-items/RE-002-node115-deps-wave-override/replay.py`
with Capstone 5.0.7. The script decodes the caller and checks 51 selected
instructions. It records all six complete FDE comparisons including raw
differences and the four-byte compiler PC32, PLT32 and GOTPCREL fields.
Tests in `tests/test_deps_wave_override_115.py` perturb the branch, key
comparison, callback reference, peer symbol and compiler opcode.

The two new rust-core windows are the Display and delegated key Debug
formatters at `0x2e97b10` and `0x2e97940`. Each uses the independently
identified formatter GOT slot from the foundation liner or daily-liner
packet. The 46 bytes of `placed.bin` are compiler output with those two
displacements calculated before comparison. No masks remain. The SIMD
helper, map Debug and both Option bodies already have registry entries.
Their comparisons here corroborate the interpretation and add no coverage.
No component gate changes or captured execution.
