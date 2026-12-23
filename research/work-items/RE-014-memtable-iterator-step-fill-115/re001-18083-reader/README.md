# RE-001 #18083 — Can a successful reader change the StepFill buffer?

Storage, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d9c9f7393eaf098492a25d82d882d1d28821fe6a. Static observation and
conditional inference for the two iterator tables in ../re001-18083-skiplist-buffer.

## Reproduce

From the repository root on Linux x86-64 using Python 3.12.3, Capstone
5.0.7 (Intel, detail enabled) and GNU readelf 2.42 (-WS, -Wr, -wf)
run the following offline. The sibling resolve.load checks digest, sections,
relocations and gapless decoding of all five FDEs. The log retains the
selected paths in VA order with raw bytes, without normalization.

```sh
d=research/work-items/RE-014-memtable-iterator-step-fill-115/re001-18083-reader
python3 -B "$d/trace.py" | diff -u "$d/trace.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Previously receiver stability was assumed between 0x5f08961 and 0x5f08851.
Take valid inner, known predicate, default provider, clear status, no prior
detail, and short lengths 8 and 0. Assume normal SysV returns, guard success,
separate stack and objects, addressable input without pointer wrap and no
concurrent mutation. Branch choices are supplied to the static walk.
No captured execution or computation of check values.

At 0x5f08964..0x5f0896f the call supplies stack output, getter return,
width and zero. Reader RBX is this stack output. The first length takes
0x5f07850 then 0x5f076de, subtracting eight for the first span. The second
takes 0x5f078b0. Thus the four calls into 0x61c3530 get lengths 0, 0, 1,
8 respectively. All three distinct leaf paths have zero stores and no calls.
Reader explicit writes are local stack slots and output offsets 0, 4, 8.
Push and call implicitly save registers and return addresses on the stack.

For equal comparisons at 0x5f079cd, 0x5f077ff, 0x5f079e5 and 0x5f078cf
(widths 1, 2, 4, 8), 0x5f07808 clears status. Outer stores touch stack
and offsets 0x68..0x6d and 0x70..0x77 only. The previous detail test skips
deallocation. The zero low byte rejoins 0x5f08819. Both loads use outer+0x50.
Neither current field (+0x10 or +0x38) changes, so the second getter
returns the same current+8. Only this second use represents default_buffer
in the model, since reader abstracts the first.

## Implementation and comparison

Four of four selected equal routes pass. Three in-memory mutations are
rejected (store into the receiver slot, nonzero result code, changed reload).
The raw trace is the comparison record. No Rust implementation, byte match,
registry entry or gate requested. No inference for longer inputs, different
providers, old detail destruction or abnormal returns. Next trace whether
a short first length can reach the second getter after error construction.

## Short-key exclusion at a655f39fccb03c548aebeee34725e4043f0b2e26

Previously the reader error event test injected status 1 without a concrete
reader input. short.py now checks the first unsigned threshold for all 128
single-byte prefixes, with the same entry and ABI assumptions above except
for length and comparison outcome. The error path precedes any width-specific
comparison. Run at the stated revision using the same tools plus GNU objdump
2.42 for the two PLT labels. The logged model digest identifies this revision.

```sh
d=research/work-items/RE-014-memtable-iterator-step-fill-115/re001-18083-reader
python3 -B "$d/short.py" | diff -u "$d/short.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

short.log records all three decoded FDE bounds and selected VA paths.
At 0x5f07858 the unsigned comparison against 7 sends 8..127 to 0x5f076de.
For 0..7 the fallthrough constructs slices of lengths 45 and zero, passes
ESI=2, EDX=0, R9D=0 and calls 0x61cf670. Its store at 0x61cf695 puts SIL
at output byte zero. The other five status bytes are cleared. With empty
second slice, 0x61cf6a4 selects 45. The allocation requests 46 bytes,
the checked copy takes 45 from VA 0x95fa40 (same file offset in .rodata),
and 0x61cf6e8 writes the terminator. Assume ordinary allocation and copy
semantics. The caller receives this pointer at output+8 and installs it
at outer+0x70. Status 2 skips the zero-code branch at 0x5f089ca and calls
0x5fceda0 with level 3. Assuming a normal report return preserving status,
0x5f08837 jumps to the false return. Only the reader getter ran.

Four model runs using the recovered triple returned (False, None), reported
the detail and never entered default_buffer. Three altered premises
(threshold, code and guard sense) failed the checks. This corroborates
the exclusion only. Report internals, long prefixes and mismatching trailing
checks remain unresolved. Next determine which long-prefix failures join
the same report gate. No new window or acceptance claim.

Base make doctor passed. make verify failed on an unrelated packet digest
for src/exchange/src/perp_trade_limits.rs and make catalogue-check failed
at tools/byte_progress.py:390 ("Comparison evidence must be hash-pinned").

## Long-prefix reader failures at 369cc8ef2efb0bda14a1322a428d41e0cc151f62

RE-001 #18083, same artifact, platform, tools and entry assumptions.
Previously only the one-byte short key was tied to the report route.
Run from root with assertions enabled.

```sh
d=research/work-items/RE-014-memtable-iterator-step-fill-115/re001-18083-reader
python3 -B "$d/long.py" | diff -u "$d/long.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

long.py first reruns short.py for the shared constructor and outer edges.
The new log adds the complete decoder FDE and selected reader instructions.
The static walk models only the decoder's shift, OR, cursor and sign tests.
Both calls pass start+5. With 88 80 80 80 hex and each possible fifth byte,
128 continuations exceed shift 28 and return null without a store. The
sixth zero is never consumed. The other 128 terminate with only the low
nibble contributing at bit 28. These are decoder cases only.

Place the failing prefix at the start or after 08 and eight readable key
bytes. At 0x5f076cf the pointer test dominates use of the loaded length,
including when the decoder did not write it. At 0x5f07731 the test precedes
the value length reload. The null edges select different .rodata slices
at 0x95cfd0 and 0x958640, then both join 0x5f0788b with empty second slice.
Under the same normal copy assumptions this gives code 2 and the recorded
35 or 34 bytes of detail. Eight injected model cases report once and stop.
Inverting either null branch or the decoder sign branch in memory was
rejected. No reader implementation or additional match credit. Next check
the same null result when width zero bypasses the reader.

## Width-zero callback before decoder failure

RE-001 #18083 at 191ffa0d8b1b852441bd09706ec318ee74e59b58.
Same digest and tools. This compares two reviewed model files from local
Git objects. Use the two revisions below for the historical log. The
checked-out model must also match one of the reviewed digests for short.py.

```sh
d=research/work-items/RE-014-memtable-iterator-step-fill-115/re001-18083-reader
t=$(mktemp -d)
git show 191ffa0d8b1b852441bd09706ec318ee74e59b58:tools/memtable_iterator_step_fill_115.py > "$t/base.py"
git show 31ab1c6d9176b4a09e8ff26c748e0609de24cbbe:tools/memtable_iterator_step_fill_115.py > "$t/review.py"
python3 -B "$d/inline.py" "$t/base.py" "$t/review.py" | diff -u "$d/inline.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Previously the event comparison covered returning parses. inline.py replays
long.py then walks 0x5f087ee to the normal return with valid inner, width
zero, known predicate, clear status, default provider, long first byte and
guard success. See ../window-5f08790.objdump.txt at 0x5f08799 for RSI to
RBP. Assume writable separate output and readable prefix. Only the provider
getter runs at +0x18. Its call precedes even the first byte load.

For 88 80 80 80 80 00 the decoder returns zero without touching the
precleared dword. No null branch intervenes. The target writes null at
output+0, zero at +8 and 0x100 at +16 then sets EAX to one. None in the
log represents null. Integers in the first slot are buffer-relative offsets.
The two terminating controls distinguish a nonnull empty slice and a
fifth byte whose upper contribution wraps out. Three instruction changes
to initialization, tag displacement and return immediate were rejected.

Both models agree on the two returning controls and raise ValueError for
the continuation case. Main omits the callback event in 3/3 traces. The
reviewed PR records it in 3/3 before callback entry, including the exception.
This supports the event change independently of malformed input policy.
No claim that normal upstream writers produce such input. No implementation,
registry candidate or gate. Next establish whether the caller accepts a
null empty result before proposing any model policy change.
