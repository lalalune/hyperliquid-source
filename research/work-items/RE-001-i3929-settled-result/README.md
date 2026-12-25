# Which outcome map is being dropped?

RE-001 #3929. Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Only the 248-byte Result release at 0x1898120
is registered. The [bare SeqMap release](../RE-001-i3929-outcome-seqmap-drop/)
at 0x18903b0, its drain and the unwind helper retain their existing owners.

The reader at 0x18e6ae0 passes stack offsets 152, 80, 152 and 80 in RDI
at relative PCs 1940, 2366, 2384 and 2414. Several copied map readers
have the same instruction skeleton. The compiler's four relocations to
the SettledOutcomeSpec result agree with all four linked calls. The
ordinary OutcomeSpec result has the same size but differs at bytes 162
and 166 in the capacity calculation. The matching variant shifts by six
and triples, consistent with 192 bytes per bucket. The unwind path via
0x1893e40 confirms that scale and calls the same drain at 0x23248a0.

The seven signed jump offsets at 0x4af9b8 select +59 twice, +197 three
times and +169 twice. The first arm loads the word at +16 before jumping
to 0x189e140. Passing the address of that word would change the receiver.
The two overflow sites use line/column pairs 2489/9 and 169/43. The
rebuild compares the object table, function bounds and unwind information.
Fast replay checks ten destinations and all 248 single-byte mutations.
211 bytes match raw, 208/208 outside the four-byte operands. This identifies
a compatible compiler specialization. It does not establish unique source
names or any settlement behavior.

From repository root with the pinned ELF and FDE index, Python with
Capstone and pyelftools, rustc 1.95.0 and the Linux x86-64 target:

```sh
p=research/work-items/RE-001-i3929-settled-result
python3 "$p/rebuild.py"
python3 "$p/verify.py"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The rebuild copies the locked seqmap-json fixture into work and retains a
reference to std::io::Error drop glue in the binary crate. No captured
code is run. Use rebuild.py --emit then verify.py --emit to regenerate.
