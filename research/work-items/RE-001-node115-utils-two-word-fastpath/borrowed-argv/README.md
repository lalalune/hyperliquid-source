# RE-001 #3929 — shared argv collection for help and unknown long options

Foundation / node-runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6029f0f09a6241b4cb63a9655e665a2028d42fd3, replay da38669e93b60ed31fc10017f519912f3ab02545.
MIT analysis. Rust alloc compiler output under MIT/Apache-2.0 terms.

## Reproduce

Change types: non-ui

Test results: Linux x86-64, cargo/rustc 1.95.0, Python 3.12,
Capstone 5.0.7, binutils 2.42, cached crates. From root

~~~sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/borrowed-argv
bash "$q/../argv-parser/build.sh"
bash "$q/build.sh"
python3 -B "$q/check.py" >work/borrow.log && cmp work/borrow.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: [offline.log](offline.log) includes both builds per variant,
FDEs, compiler and placed hex, disassembly and final JSON. No captured
execution. Static checks only. The adjacent help-route probe also replayed
on da38669e9 with identical 34 outcomes and only the cli.rs digest changed
to c2026695afcfeb1d0f91bd998a443a20c7c55251b2dc5687c49a90a775e2f062.
Use bcca64a37 for that packet's historical byte-for-byte log.

## Evidence

Proof of change: the previous owned ArgsOs probe yields 723 bytes.
Changing only the iterator argument to a mutable borrow in the same
locked ThinLTO overflow-checked release yields a new complete 693-byte
rust-alloc window [0x165ae70,0x165b125), file offset 0x1659e70.
The two SpecFromIter symbols share one compiler section. Count it once.
Trace instantiate through get_matches_from_safe_borrow to get_matches_with.
Field 4324 names the long-option collector followed by the UTF-8 projection
at 4371. Field 9777 selects parse_help_subcommand whose field 34 names
the other alias. Compare clap 2.34.0 src/app/parser.rs lines 740 and
1672–1677. Target calls 0x1631f10 and 0x1636487 converge. The former
feeds the existing 0x165b410 projection via pointer and pointer + 24*len.

## Implementation and comparison

The first word at RSI distinguishes no cached state (high bit plus one),
cached end (high bit only) and a cached item. The collector clears it
before inspecting the old word. A pointer at +24 leads to cursor/end
at +8/+24. Empty output is (0,8,0). Otherwise storage starts at
max(4, remaining + 1) elements of 24 bytes, with the size check at
0x165af1b and reserve slow path at 0x165b077. Output order is capacity,
pointer, length. This is a local layout observation.

The unique GOT slots in [0x64df000,0x64ee000) use the allocator bindings
from argv-parser. The linked create_usage_with_title predicts reserve
via 0x1663551. PLT resolves by _Unwind_Resume JUMP_SLOT. Use the ordered
drop assignment in RE-002-node115-clap-drop-runs-link for Vec<OsString>.
Both adjacent drops fit the compiler template. Swapping in the Vec<String>
address fails the parent comparison. The generic RawArgs registry label
alone cannot distinguish them.

## Results and limitations

659/693 raw becomes 693/693 after four GOTPCREL and five PLT32 fields.
No masks. Reject each changed binding, a one-byte shift and truncation.
Register 0x165ae70 as one dependency, with no new credit for helpers.
The compiler-only hex starts at byte zero of the compiler line payload.
The final JSON records all field offsets and hashes. Borrowing narrows
the outer consumer to 1373 versus 1379 but widens get_matches_with to
18026 versus 17970. The help caller is 2671 versus 5745. No gate.
Next test the six-byte consumer gap for changes in iterator cleanup.
