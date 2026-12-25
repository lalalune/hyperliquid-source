# RE-010 · BatchModify and CancelByCloid admission guards

Issue #3924, action-dispatch. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 19f8801cc3. Static ELF VAs. No captured program ran.

## Observations

The nested selectors at 0x4e10080 and 0x4e0fd10 reference tables 0x915ca4
and 0x915b34. In both, arm 2 and arm 4 pass the payload at +8 to separate
guards. All four guards compare the length at +16 with 10,001. At or
above the threshold they store error tag 0x158 and the input vector address.
Below it they pass a start pointer, end pointer and context on the stack.
The scales in the end calculation establish strides of 80 and 20 bytes.
The length error therefore precedes every row lookup.

## Evidence

| Arm | Selector call | Complete FDE | Guard field | try_process | Raw |
| --- | --- | --- | --- | --- | --- |
| 2 | 0x4e101c8 | 0x5132e10..0x5132e6a | +77 | 0x50fa3b0 | 86/90 |
| 2 | 0x4e0fe58 | 0x5132e70..0x5132eca | +77 | 0x50fa240 | 86/90 |
| 4 | 0x4e101fa | 0x51332c0..0x5133317 | +74 | 0x50fae20 | 83/87 |
| 4 | 0x4e0fe8a | 0x5133320..0x5133377 | +74 | 0x50fb250 | 83/87 |

Four previously unregistered FDEs. Zero raw-identical functions, four
relocation-qualified, zero unmatched. 338/354 raw bytes and 338/338
outside fields agree. [rebuilt.hex](rebuilt.hex) concatenates the four
unaltered linked Rust symbols. [records.json](records.json) contains the
target bytes, differences, destinations and compiler input hashes.

Each guard has one E8 field, R_X86_64_PLT32 with addend -4. The verifier
decodes each call on both sides. One linked ELF has four distinct guard
symbols and four separate collector symbols. Following each compiled
collector through the set and vector FromIterator calls reveals the asset
load, row stride and DEX offset, which select the case independently of
symbol order. Both selectors also have an edge to a previously studied
[DEX selector](../RE-010-i3924-action-dispatch-dex-name-keys-wave2/README.md).
Those peers distinguish +0x7c0 and +0x1330. The target collectors must match
the [collector packet](../RE-010-node115-selection-collectors/records.json)
by address and SHA-256, including their distinct first call destinations.
Their 342 non-relocation bytes each also agree with the corresponding
compiled collector. These additional checks earn no callee credit.

## Inferences and limits

The key layout follows the MIT selection-collectors probe. Asset offsets
+56 and +16 and the classifier projection follow the [asset scopes](../RE-010-node115-dispatch-low-asset-scopes/README.md).
The first single-use iterators inlined try_process, producing 279 and 276
bytes. Keeping a second consumer reproduced the call boundary. These
harness roots are excluded. The original row types, unobserved error
variants, downstream state semantics and exception tables remain open.
No gate change. Next compare the analogous guard for plain cancellation
inlined into the same selectors.

## Catalogue blocker

At base 19f8801cc3, catalogue generation rejected overlapping target
windows. Both node115-i3919-l1map-string-dedup-231a5e0 and
node115-xcopy-231a5e0 claimed [0x231a5e0, 0x231a796) as rust-alloc.
The source SHA-256 in both is
`56bd78c927ec5b3aaeb5abf9f5779e0b5a0b836c1a321f84698ed3f2df75e0bb`.
Target hashes and all four GOT field definitions also agree. Removed
only the later redundant registry row from dep-rust-alloc-01.json.
Both packets remain intact. The exact-copy suite requires every strict
record to retain its registry row. No comparator changes.

## Reproduce

Python 3.12.3, pyelftools 0.33, GNU objdump 2.42 for inspection.
rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, checked
overflow, thin LTO, 16 CGUs and 256 for the classifier following B19,
vendored tikv-jemallocator 0.6.0 (two cfg warnings), --emit-relocs.
[Offline log](offline.log). Controls include redirects on both sides,
a valid alternate collector with the same guard shape, field substitutions,
tag and length changes, empty sets, duplicates, 10,000 and 10,001 rows.

~~~sh
p=research/work-items/RE-010-node115-dispatch-low-row-guards
python3 -B "$p/verify.py" --rebuild
CARGO_HOME=$(mktemp -d) CARGO_TARGET_DIR="$PWD/work/spot-build" cargo test --offline --locked --manifest-path "$p/Cargo.toml"
python3 -B -m unittest -v tests.test_dispatch_low_row_guards_115
python3 -B -m unittest -v tests.test_exact_copy_registration_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

2026-12-22: the shared classifier lib (dispatch-low-asset-scopes/lib) includes RE-004 harness files, which since f67f0d4da0 call crate::spot_meta; lib.rs now includes spot_meta.rs too, so the lib builds again. The packet was regenerated with verify.py --rebuild --write: linked addresses and ThinLTO symbol hashes moved, every count of equal bytes outside relocation fields is unchanged, and raw-equal counts changed only where a relocation field now happens to share a byte with the node (offline.log).
