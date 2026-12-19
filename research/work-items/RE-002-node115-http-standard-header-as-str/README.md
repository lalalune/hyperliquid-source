# RE-002 #11355: node #115 `StandardHeader::as_str`, five unmatched copies of one shape

- Component ID: foundation, dependency vendored-crates (`http` crate). Same placement as the registered
  `StandardHeader::as_str` window `data-equal-2e768f0` and `StandardHeader::from_bytes` at 0x2e51860.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: the ELF is read, never executed.
- Source commit / reference commit: rustc 1.95.0 (59807616e 2026-04-14); independently written stand-in in
  [probe/lib.rs](probe/lib.rs) (MIT). No crate source was downloaded or copied; the `http` crate is not on the box.
- Claim status: observation for every byte and table comparison; inference for the names `http` and
  `StandardHeader::as_str` (the strings are the `http` standard header set, and the registered window 0x2e768f0
  carries that harness symbol). The `http` version is not established.
- Scope included: the shape cluster 0x177e6a0, 0x2e542f0, 0x2e5a4d0, 0x2e69e40, 0x2e97c40 (5 complete 30-byte
  FDEs, 150 bytes), item 5 of #11355 ("looser clusters: solve one member"). Excluded: the lookup tables as data
  windows (the registry has no data windows), and every other unmatched shape.

## Question

The #11355 census of unregistered repeated shapes (complete `.text` FDEs of at least 12 bytes that no registered
window overlaps, grouped by size, bytes outside rel32/disp32 fields and field positions) has 1,054 shapes with no
matched member at 2a968c5f44 (main 842bc1ef86 plus this lane's open copy-search rerun): 7,213 unregistered FDEs; the
shapes hold 3,719,456 bytes, 1,618,028 distinct. [census.py](census.py) recomputes it; with this packet's windows
registered it prints 7,208 FDEs and 1,053 shapes (3,719,306 bytes, 1,617,998 distinct).
One of them is five copies of a 30-byte function. What is it, and does a compiled body match all five?

## Evidence

Each copy is two RIP-relative LEAs and a lookup by the byte in dil (0x177e6a0 shown):

    lea   0x482c10(%rip),%rax        ; field at +3: 81 qwords, the string lengths
    movzbl %dil,%ecx
    mov   (%rax,%rcx,8),%rdx
    lea   0x482e98(%rip),%rsi        ; field at +18: 81 int32 offsets, string - table
    movslq (%rsi,%rcx,4),%rax
    add   %rsi,%rax
    ret

- The relative table starts exactly 81 * 8 bytes after the length table in all five copies, and both tables
  resolve to the same 81 strings in the same order, `accept` ... `x-xss-protection` (the list is in
  [records.json](records.json), `strings`). Tables: 0x482c10/0x482e98, 0x619c28/0x619eb0, 0x61bf50/0x61c1d8,
  0x61d710/0x61d998, 0x623998/0x623c20, all `.rodata`.
- The registered `as_str` at 0x2e768f0 (`data-equal-2e768f0`) is another compilation of the same match: its two
  tables are absolute (a length table indexed by `eax << 3`, then a pointer table in `.data.rel.ro` at 0x6459df8).
  It is therefore not a twin of these five, which is why the copy search never registered them.

## Implementation and comparison

[probe/lib.rs](probe/lib.rs) declares `StandardHeader` with 81 variants, named after the strings in table order,
and `as_str(self) -> &'static str` as a `match`. [build.sh](build.sh) compiles it with rustc 1.95.0 (opt-level 3,
one codegen unit, overflow checks, v0 mangling) to an object; nothing is linked or run. LLVM turns the match into
the same length table and relative table (`.rodata..Lswitch.table...` and `...1.rel`).

| Check (verify.py) | Result |
| --- | --- |
| bodies.bin (30 B) vs each copy, outside two PC32 fields at +3 and +18 | 22 of 22 bytes equal, 5 of 5 copies |
| Raw-equal bytes (fields unfilled) | 22 per copy, 110 of 150 |
| Length table: 81 qwords equal the probe string lengths | 5 of 5 |
| Relative table: 81 entries name the probe strings, in order | 5 of 5 |
| `--rebuild`: body and rows reproduced; object length table equal to all five #115 tables; 81 PC32 entries name the probe strings | passes |
| One-bit flips of every byte outside the fields | 880 of 880 rejected |
| Both rows moved by one byte | 5 of 5 rejected |
| Adjacent swaps of two strings | 400 of 400 rejected |
| The absolute-table body 0x2e768f0 against bodies.bin | rejected |

Registered in `research/byte-windows/dep-vendored-http-header-as-str.json`, ids `node115-http-header-as-str-*`:
5 windows, 150 bytes, relocation-qualified, 110 raw-equal. No other window overlaps them.

## Reproduce

```sh
P=research/work-items/RE-002-node115-http-standard-header-as-str
python3 $P/verify.py              # target, controls and registry; needs only the pinned ELF
python3 $P/verify.py --rebuild    # also compiles probe/lib.rs with rustc +1.95.0 under work/
```

Python 3.12. [offline.log](offline.log) has the output, and the
`RE-002-node115-perpdex-owner-drop/tools/relmatch.py --all` run: of all 133,480 `.text` FDEs, registered or
not, the compiled body matches exactly these five, with no contradicted reference.

## Results and limitations

- 5 windows, 150 bytes. No progress gate is requested.
- The variant names are inferred from the strings; only the order and the strings are binary-backed. A different
  enum with the same 81 strings in the same order compiles to the same bytes.
- The census of 1,054 unmatched shapes is the input to the next units of #11355 item 5. Of the 26 shapes of at most
  120 bytes, most are drop glue and forwarding thunks whose fields reach unmatched callees.

Next question: which of the next small shapes (for example the 84-byte 6-copy cluster at 0x23fade0, or the
37-byte 4-copy drop at 0x2c91f80) can be compiled from a stand-in whose callees are already registered?
