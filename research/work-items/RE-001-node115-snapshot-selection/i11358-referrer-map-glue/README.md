# RE-001 #11358 · Referrer map destruction and cleanup guard

Foundation / node runtime, rust-core. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 90b70f73050140740ae78e2f823fa097fc50a066. Static ELF VAs, ends exclusive.

## Evidence

Change types: non-ui

Proof of change: On this base the harness-rematch-05 entry for 0x2433140
reports two of three references agreeing and an unidentified type.
There was no registered parent at 0x247cc70. Sibling
i11358-referrer-unwind-ownership traces CLI cleanup through 0x2776b70
to this parent. The Rust witness takes the address of map and value
drop glue. It produces these complete STT_FUNC and target FDE comparisons.

| VA range | Raw equal | Outside relocations | After placement |
|---|---:|---:|---:|
| 247cc70..247cd3b | 179/203 | 179/179 | 203/203 |
| 2433140..243319f | 89/95 | 83/83 | 95/95 |

The two calls around each value drop name the same dying_next symbol.
The intermediate calls at 247ccfe and 243317e both name Choice drop.
The parent calls this specific IntoIter DropGuard in its landing pad
at 247cd28. The other two references resolve to the unwind PLT entry
and panic_in_cleanup GOT slot. All nine displacements reproduce the
target bytes using symbol or slot VA plus addend minus field VA.
Only four bytes per ELF relocation are excluded in the middle column.
No other masks. Zero raw-equal and two relocation-qualified functions.

## Reproduce

Test results: From repository root with work/ present, Python 3.12.3
with assertions, pyelftools 0.33, Capstone 5.0.7, rustc 1.95.0
59807616e1fa2540724bfbac14d7976d7e4a3860, LLVM 22.1.2.

~~~sh
p=research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-map-glue
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: trace.txt includes FDE headers, target bytes, raw object
hex, relocation offsets (decimal), types, addends, symbol names and
destinations. Replay uses the sibling storage reader and compiles in
temporary directories with rustc +1.95.0 --edition=2024 -O
-Ccodegen-units=1 -Coverflow-checks=yes -Cllvm-args=-inline-threshold=75
--emit=obj probe_map.rs. No linking or execution. Two builds agree on
both functions and all relocation tuples. Each one-byte destination
shift fails equality. Threshold 100 produces 260 and 154 bytes.
An exploratory allocator harness lacked cached cc 1.14.0. The final
probe uses only the sysroot and needs no Cargo dependencies.

## Interpretation and limits

The MIT layout witness follows RE-001-node115-snapshot-row-drops.
A 20-byte key and 56-byte enum fit the observed layout. Neither the
exact nominal types nor the original optimizer settings are established.
The address assignments use independent target records for dying_next
(node115-w20-sysroot-mono-2441cc0, linked bytes rechecked), Choice
(node115-snapshot-row-drop-24389b0) and panic (node115-std-1680cab).
Callee code from this specific object is outside the two comparisons.
No whole-link, exception metadata identity or acceptance gate claim.

Controller candidate for registration is the 203-byte parent. Annotate
the existing guard with this alternative witness only once. Next verify
cursor advancement and allocation release across subtree boundaries.
