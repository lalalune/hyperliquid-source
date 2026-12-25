# RE-002 #11390 · Vec reserve failure through alloc and std

Foundation, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b53552f07e2a0bab7488996cf4f47cf1bdbe9caa. Addresses are ELF VAs.

## Evidence

Change types: non-ui

Test results: Two matching offline replays from repository root using
Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, GNU ar 2.42 and
rustc 1.95.0 (59807616e, LLVM 22.1.2).

    set -eo pipefail
    d=research/work-items/RE-002-node115-i11390-a/vec-error
    mkdir -p work
    python3 -B "$d/compare.py" | cmp - "$d/offline.log"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.log contains complete method and FDE bytes, object
references, target relocations and negative controls. The prior vec-retry
comparison and its synthetic local Rust probe replay transitively. No
captured execution, forced allocation failures or target-sized allocations.

Proof of change: RE-002-node115-rawvec-error-source left the source location
and nonzero destination open. The retained byte Vec caller now connects to
both error paths, including the diagnostic and two otherwise ambiguous pairs
of wrappers. These are published MIT OR Apache-2.0 compiler objects from
liballoc-6e6df4ffe0af4d15 and libstd-d1237ef7159db0a2 (std object SHA-256
ed7c4fbd4b8f6874e87861bbd8c887d53a71384bad51eb78e2e0bc157ff9e87b).

## Implementation and comparison

At 0x5c7f85e carry selects zero in EDI. For valid byte slices and Vec
lengths the sum fits usize. A larger-than-isize layout can still fail
the SETA at 0x5c8ba20. Doubling capacity 2^62 suffices even for one
extra byte. BOUND columns are capacity, used, additional, chosen size
and branch for synthetic arithmetic inputs. Layout rejection writes zero
at result +8. A null allocator result instead stores alignment at +8
and size at +16. Both set tag one. The former leaves +16 unspecified.

| Start | Source section | Raw / placed |
|---|---|---:|
| 0x141e264 | alloc 106 handle_error | 13 / 21 |
| 0x141e280 | alloc 108 capacity_overflow | 17 / 29 |
| 0x141e251 | alloc 104 handle_alloc_error | 15 / 19 |
| 0x5c827a0 | std 589 allocation handler | 16 / 19 |
| 0x5c9af00 | std 1317 rust_oom | 23 / 26 |
| 0x5c78370 | std 327 short backtrace | 7 / 9 |
| 0x5c81140 | std 481 hook dispatch | 35 / 44 |
| 0x5c9b050 | std 1329 process abort | 7 / 9 |
| 0x5c9fd70 | std 1505 Unix abort | 7 / 10 |

RDI zero selects 0x141e280 through 0x64df6b0. Section 121 has identical
unplaced code but says allocation failed. Section 108 supplies capacity
overflow at 0x456d73 and tagged length 35. Only 0x63f3cf0 matches all
24 location bytes plus the RELATIVE reference to the 80-byte path
0x44a7ae, raw_vec/mod.rs line 28 column 5. The function calls panic_fmt.

Nonzero alignment reaches two separate 19-byte argument swaps. Their
unplaced code agrees but their GOT slots differ. The pair restores
(alignment, size) at rust_oom. Its stack tuple passes through the
short backtrace wrapper to the indirect call at 0x5c81164. A zero
hook at 0x64fffb8 selects 0x5c9ad9a. If the hook returns, the second
9-byte wrapper reaches the abort import at 0x64ec518. Substituting
the short backtrace call target fails. All code fields use S-4-P,
no masks. Source symbol roles infer names from matched edges.

## Results and limitations

140/186 raw, 186/186 placed across nine registered bodies. No repeat
credit for text or diagnostic data. All nine 28-byte frames place.
Controller candidates below had no interval overlap in the base
research/catalogue/data-coverage.json. Check again before registration.

| libstd .eh_frame offset | FDE VA | Function | Raw / placed |
|---|---|---|---:|
| 0xd54 | 0xfe10f0 | 0x5c78370 | 21 / 28 |
| 0x406c | 0xfe25a4 | 0x5c9b050 | 21 / 28 |
| 0x4850 | 0xfe27b8 | 0x5c9fd70 | 21 / 28 |

CANDIDATE and FRAME_BYTES give source and target hashes and full bytes.
Place CIE distance at +4 to 0xca6ed8 and initial PC at +8. Compare
the CIE itself and reject individual byte flips. No matching FDE-sized
setter with the same GOT slot was found. Other setters, actual hook
state, imported runtime behavior and whole-node identity remain open.
No gate requested. Next compare the default hook at 0x5c9ad9a and
its formatting data.
