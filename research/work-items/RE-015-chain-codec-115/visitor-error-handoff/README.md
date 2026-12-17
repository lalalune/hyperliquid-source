# RE-015 #3909 • Rejected chain names and expected alternatives

Global configuration (constants). Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `798b48c8a2472b3b2fdb26b7f52db04590c772ab`. Independent MIT Rust
in `src/node115-chain-name-codec`. Previously the Rust caller discarded
the spelling on rejection and tests filtered invalid UTF-8 before comparison.
The new raw classifier handles arbitrary bytes, while TryFrom on strings
retains the rejected spelling and Display reconstructs the common diagnostic.

## Reproduce

Linux x86-64, Python 3.12.3 with Capstone 5.0.7 and rustc 1.95.0. From root

```sh
d=research/work-items/RE-015-chain-codec-115/visitor-error-handoff
mkdir -p work
bash "$d/check.sh" > work/replay-visitor.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

check.sh records exact flags, compares executable hashes from two optimized
builds and invokes the offline replay. See offline.log for source and lock
hashes, raw instruction bytes, FDE bounds, RELATIVE records and test output.
Only the new probe and source tests execute. The captured ELF is read as data.

## Evidence

Linked ELF VAs. Each visitor calls one helper. With count 4 the test of
r8 (first three) or rcx (last two) takes the nonempty alternatives path.
The final column gives the next direct call on that path.

| Visitor | Table | Helper | Sink |
|---|---|---|---|
| 0x14be010 | 0x63f8748 | 0x14a1970 | 0x14a9620 |
| 0x2690cd0 | 0x6437328 | 0x17fbba0 | 0x18be120 |
| 0x4682610 | 0x64915a8 | 0x2f7fef0 | 0x3046740 |
| 0x2690d70 | 0x6437328 | 0x2cf1360 | 0x2e31fb0 |
| 0x46826b0 | 0x64915a8 | 0x45a8fe0 | 0x46f32c0 |

All five build two formatting arguments for the template at 0x4365be.
The input pair passes via one of three thunks to slot 0x64df720.
The alternatives pair uses slot 0x64dfee0, relocated to 0x5c4f1a0.
Count four bypasses the 1, 2 and 0 arms. The path writes seven bytes at
0x9451d5, formats the first entry with 0x44617d, then advances by
16 bytes per entry and writes the two-byte separator at 0x9451dc
before each remaining entry. Thunk 0x5c4f120 follows the extra pointer
and uses the same pad slot. The registered rust-core windows at
0x167fa70 and 0x1680500 identify Formatter::pad and fmt::write
for slots 0x64df720 and 0x64df6f0. The three tables supply twelve
RELATIVE string addresses and adjacent little-endian u64 lengths.

## Implementation and comparison

The parent interpreter checks visitor control flow and input arguments.
Replay additionally checks table and count on every rejection and all
16 scratch output bytes with a sentinel error stub. Tagged helpers receive
the output pointer directly. Result visitors set byte zero to 1 and copy
the stub return to +8. The diagnostic oracle separately interprets the two
selected format templates (length-prefixed runs and 0xc0 substitutions)
and four-entry list from the ELF. It assumes ordinary successful formatting.
It does not execute the helper bodies. Rust receives length-delimited input
and expected bytes. The original 6,675 cases plus NUL and a multibyte
string with newline and backtick run for each visitor.

## Results and limitations

33,385/33,385 comparisons agree. Each copy gives 4 tag successes,
3,345 UTF-8 messages and 3,328 raw rejections. Reversing the list and
independently corrupting separators both fail the Rust comparison.
Invalid UTF-8 is only a classifier control. No assertion about upstream
reachability, error object ABI, allocation, decoder location suffixes or
failure during formatting. No masks, additional registered windows or gate
requested. Next trace the two sink families through error object creation.
