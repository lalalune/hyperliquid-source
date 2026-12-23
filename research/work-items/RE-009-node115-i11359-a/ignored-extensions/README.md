# RE-009 #11359 · ABCI restart unknown extensions

Storage / serialization. Linux x86-64 node #115 artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4c084ef5080e520676c4c2801bcc0d3aef97d6e6. ELF VAs.

## Evidence and interpretation

The ignored-depth packet left extensions open. At the unknown field
call 0x1b451e7 the remaining depth is 31. offline.log binds the caller
and callee FDEs and records selected instructions and signed table entries.
All eight extension markers reach 0x19ccbad via 0x5064dc. Subtraction
of c7 indexes 0x506860. The first three read big-endian lengths of
1, 2 or 4 bytes, exhausting short headers with tag 1. The final five
select constants 1 through 16 by powers of two.

At 0x19cd05e even an empty extension spends depth. Zero after decrement
returns 8 before the type byte. Otherwise an absent type yields 1.
The stores through 0x19cd08d commit exactly one type byte without
inspecting its value. Unsigned borrow at 0x19cd091 leaves the entire
short payload in place with tag 1 and error word 0x2500000003.
Success commits the payload and writes 9. Both paths through 0x19cd0c0
restore the saved depth. This local restoration does not imply outer
array restoration on error.

## Reproduce and compare

From repo root with make fde-index populated, Python 3.12.3, Capstone
5.0.7, rustc 1.95.0 and sibling ignored-scalars offline Cargo lock.
Only local Rust runs. run.sh records flags.

~~~sh
p=research/work-items/RE-009-node115-i11359-a/ignored-extensions
bash "$p/run.sh" >work/i11359-ext.log
cmp "$p/offline.log" work/i11359-ext.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

ext.rs projects one extension under 0..30 singleton arrays. Independently
compare branch-derived tag and cursor to rmp-serde 1.3.0 IgnoredAny
by decoding every surviving positive fixint and requiring marker EOF.
The log samples are input hex, tag, consumed and remaining counts.
Full streams are hashed, with output in work/i11359-ext/cases.log.
An initial generator attempted to encode fixed sizes into zero header
bytes and stopped before comparison. Fixed markers now omit the count.

## Results and limitations

9975/9975 passed including truncated counts, maximum declared lengths,
missing type, partial payloads, six type values on success and depth
precedence. Before packet creation make catalogue-check failed on
unpinned comparison evidence at tools/byte_progress.py:390.
No captured execution, compiled comparison, normalization, registration
or gate. Certificate checks and recorded-root replay remain open.
Next resolve the ignored string call at 0x19cd038.
