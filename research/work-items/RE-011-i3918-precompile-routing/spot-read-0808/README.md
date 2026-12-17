# RE-011 #3918 Spot read at 0x0808

Component evm. Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ff5d15949abb480aa6f4256152490e9bb756dbb4. Which decoded IDs
reach a book read and when does the output gas check run?

## Reproduce

From the repository root at the packet commit on Linux x86-64, with
src/evm/Cargo.lock unchanged and tool versions logged by replay.sh

```sh
q=research/work-items/RE-011-i3918-precompile-routing/spot-read-0808
bash "$q/replay.sh" >/tmp/spot.log && diff -u "$q/offline.log" /tmp/spot.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui
Test results: 13 baseline EVM tests passed in the preceding read-abi-integers packet. Both builds here pass 15 tests and 19044/19044 oracle cases including 15911 book calls each.
Proof of change: src/evm/src/precompiles.rs previously left the whole callback to dispatch callers. execute_spot_read_precompile resolves the book index, handles malformed and unresolved requests and returns a gas-checked ABI word. src/evm/tests/spot_read.rs connects it through dispatch_read_precompile.
Runtime logs: offline.log includes FDEs, relocation targets, raw callback and selected helper instructions, both error jump tables, fixture hash and comparison results. Only reconstructed Rust executed.

ELF VAs, exclusive ends. Sibling placement replay pins the 0x646e618
entry to 0x38e35f0..0x38e3b36. Input length and gas guard the
0x3896ec0 call (see ../read-abi-integers). Non-12 tags construct
Invalid input with overlapping stores. At 0x38e37fa the direct index
must be at most 9999 and strictly below the count at state+0x20.
From 100000000 the quotient uses reciprocal multiplication and only
remainders 0 and 1 enter 0x46aac00 through slot 0x64e5b38.

Observed high-ID path, with inferred logical field names

- 0x46aa5c3 subtracts the base, divides by ten and selects offset
  0 or 32. The pair map at resolver argument +0xd8 has 160-byte
  records. Offset +0x18 plus the selection gives the token index.
  Token records have stride 344 and require exactly one spot at +0x58
  (count +0x60). Lookup failure returns a clear low bit.
- 0x46aac47 selects the spot's first qword at stride 32. Slot
  0x64e5a60 resolves to 0x3c087b0. It reverses the token via a
  24-byte entry and compares both pair members (+0x18 then +0x38).
  Codes below two reconstruct an encoded ID. Otherwise the comparison
  at 0x46aacc0 uses the raw index. Equality yields 0x1a2, present
  byte 1, index at +16. Failure yields 0x195.
- Other rejected IDs use tag 0x66 and the zero-extended ID.
  Both errors pass zero in edx to 0x46de430. Signed jump entries
  select 0x46de4ca and slot 0x64e28a0 reaches 0x46ef710.
  The second table selects 0x46f2c8e (unsigned decimal 0x46dd620)
  or 0x46f12f1 (12 literal bytes). The returned string triple goes
  to the ordinary error arm. Error names are semantic inferences.
- 0x38e387a calls slot 0x64e4e90 with state, index and context+0x28
  pointer. 0x3c11570 bounds-checks the index and loads the token.
  The callback byte-swaps its returned qword after 24 zeros and
  compares 33 times input length plus 2056 to gas at 0x38e391c.

## Results and limitations

vectors.py uses target immediates and strings with synthetic snapshots
specified in oracle.rs. Direct indices include the 10000 cutoff despite
10001 entries. Pair 7 and the largest encodable pair swap the two
indices. Cases cover all lengths through 2001 at both gas thresholds
and one below each, dirty tails, invalid residues and missing pairs.
Rust tests include dirty padding, ambiguous/empty token lists and a
wrong reverse identity. This is a static comparison. No masks, compiled
identity, registry addition or gate requested.

Assumes consistent in-bounds native tables, representable pair IDs and
successful allocation. Rust maps model logical lookups only. Corrupt
internal pointers, panic paths, formatting internals and book valuation
are excluded. Next trace the fallback at 0x3c1184d through slot 0x64e9558.
