# RE-015 #3909 • Price-key order in both duration backings

Global configuration, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 32f95ac2a86f427f3beec24e8a7fd61ada2204a0. Independent MIT instantiation,
rustc 1.95.0 sysroot alloc under MIT OR Apache-2.0.

## Evidence

Change types: non-ui

Proof of change: duration-tree established traversal. RE-001-node115-oracle-entry-lifecycle
identified selected scalar lookups and left tree behavior outside its model.
Here two complete compiler-generated searches agree with the target, including
the pair arms. ELF VAs below are hexadecimal, ends exclusive.

| Proposed foundation / rust-alloc window | bytes | direct call sites |
|---|---:|---|
|35bf930..35bfa82 search_tree|338|3902299, 3cc869f|
|45511c0..45514c3 VecDeque binary_search_by|771|3cc850e, 3ce769e|

366faf2 adds 78 to the owner and stages variant zero before 366fb10
calls 3cc83c0, then 366fb18 gets the value and writes time records at
+8 and +14 hex. At 3cc84f2 the high-bit-only sentinel selects 3cc867b
(root +8, height +10, key copied from R14). Otherwise 3cc850e passes
R15 and R14 to flat search. This connects the previous owner layout and
duration-tree key/value regions. Field attribution across separate callers
is an inference. No pointer identity between runtime instances is assumed.

At 35bf984 and 35bfa23 query minus stored variant gives scalar before
pair. Scalar subtraction at 35bfa39 orders selector zero before one.
35bf996 uses unsigned SETA/SBB on the +8 word then zero-extended kind
at +1 on equality. Only +1 continues the scan. Equality returns tag zero,
otherwise descend through +220 or return tag one at a leaf. Flat search
uses stored minus query, including the wrap pivot at 45511f9..455123c
and final candidate at 455127f..45512d4. Returning index in RDX with
RAX zero indicates found. Applying pair-and-scalar names gives usdtUsdcPx,
nativePx, then unsigned number and Spot, Mark, ExternalPerp as tiebreak.
This applies to valid variants only.

## Reproduce

From repository root with work/ present, Python 3.12.3, Capstone 5.0.7,
GNU objdump 2.42 and rustc 1.95.0 x86_64-unknown-linux-gnu. Static only.

```sh
q=research/work-items/RE-015-spot-mark-callers-115/duration-search
rustfmt --edition 2021 --check "$q/search.rs"
python3 -B "$q/replay.py" | cmp - "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: offline.log records input hashes, symbols, complete section
bytes, FDEs, decoded target bytes and selected caller slices. Replay scans
.text for E8/E9 candidates and validates each in the caller FDE. Indirect
references remain open.

## Implementation and comparison

Test results: rustc --crate-type=lib --edition=2021 -O --emit=obj
-Cllvm-args=-inline-threshold=100 with a single -o yielded 60/338 different
tree bytes and a 787-byte flat wrapper. With -Ccodegen-units=16 and
--out-dir, two builds agree on both full alloc sections, 1109/1109 bytes
raw, no masks, relocations, data references or external edges. Rejected
321 instruction-start flips and both truncations. No Cargo dependencies,
link or target execution. Build options reproduce these bodies without
establishing original flags. The opaque four-word value models size and
alignment only. Controller can use the split hex rows in FDE order for
the two dependency registrations after overlap review. No gate requested.
Next integrate this ordering with actual duration serialization in Rust.
