# RE-011 · #11361 / #3922 · Which replies display the transaction fee caps?

Component `evm-rpc`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository baseline and shared Python readers at
`153f76d715f41bfd283725a1f906b1842fc33dbb`. No external source used.

**All three populated single-transaction replies reach the tagged writer
directly. Both full block views and both system lists reach it per item.**
The selected type 2, 3 and 4 arms supply both `maxFeePerGas` and
`maxPriorityFeePerGas`. Hash-only block views bypass the transaction writer.

## Reproduce

From the repository root, Linux x86-64, Python 3.14.10 and Capstone 5.0.7.
The verifier reads the pinned file as data and writes to stdout only.

```sh
set -eu
d=research/work-items/RE-011-node115-i11361-feecaps-readers
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/verify.py" | cmp - "$d/offline.log"
```

The original capture command was `python3 -B "$d/verify.py" > "$d/offline.log"`.
[Offline results](offline.log) include 62 selected FDEs, 25 relative
relocations, the imported memcpy slot, raw data, selected instruction bytes,
20 copy paths and 24/24 rejected local mutations followed by a clean replay.
Each control changes one byte of an instruction in the decoded view, decodes
the replacement at the original VA and requires the corresponding check to
fail. Examples include shifted list length, shorter transaction and block
copies, reversed null and array branches, a different tag and a different
formatter. The artifact stays read-only.

## Evidence

All numbers below are hexadecimal linked ELF VAs or offsets unless stated
otherwise. Text file offsets subtract 0x1000. The checker searches
`.eh_frame_hdr` for each selected entry, follows its actual FDE and CIE,
checks the PC-relative start, range and section bounds, and decodes the
entire unwind extent in Intel syntax. FDE lines give exclusive ends and
body digests. No operand masking. Names below describe the inferred roles
of the observed calls, tags and layouts.

### Registration and ready results

The method column omits `eth_get`. Each row checks the literal and length
at registration in 0x2a05f60, the adapter's callback table and the
callback's returned future table, then the poll's chosen handler table.
All three links use relative relocations at table +0x18. The poll actually
calls [rax+0x18]. The generic registration and scheduling code is outside
the slice. The table shows the registration **call**, request poll entry,
handler entry, call inside the handler and reply call inside the poll.

| Method | Register | Poll | Handler | Store call | Reply call |
|---|---|---|---|---|---|
| TransactionByHash | 2a0631f | 2d0b590 | 2a267a0 | 2a26b6e | 2d0bb03 |
| TransactionByBlockNumberAndIndex | 2a062e9 | 2d07e10 | 2a29d30 | 2a29fa9 | 2d08393 |
| TransactionByBlockHashAndIndex | 2a062b3 | 2d0ab90 | 2a29760 | 2a29b57 | 2d0b164 |
| BlockByNumber | 2a06139 | 2d058b0 | 2a24880 | 2a24ac8 | 2d05ec0 |
| BlockByHash | 2a06103 | 2d04540 | 2a23350 | 2a2372a | 2d04be8 |
| SystemTxsByBlockNumber | 2a06499 | 2d05000 | 2a288e0 | 2a28b2e | 2d054c7 |
| SystemTxsByBlockHash | 2a06463 | 2d0dfd0 | 2a28300 | 2a286da | 2d0e4f7 |

The new link is the populated object across these calls. ORIGINS lines
track in-order byte positions through scalar and SIMD moves and memcpy
on selected CFG paths. For each method the handler takes the store's
result into its return buffer. The poll takes that buffer into the reply
argument. The three builders then pass the corresponding object to their
JSON writer. Offsets are local to each frame. For example, the by-hash
poll moves the 0x230 bytes from stack +0xf0 to +0x550, including the
0x1e8 tail via 0x2d0b94b and 0x2d0ba04. Shortening that tail loses origins.

**Single transaction.** On a hit, 0x2a26ae8 and 0x2a26af0 take two
words. The second lands at future +0x18, also used by the indexed
methods. All three call 0x2a0c920. It saves +0x18 at +0x28 and passes
that index in rdx at 0x2a0cd5d. Call 0x2a0cd71 through 0x64e2250 reaches
0x171fb30. The unsigned index check at 0x171fc9a takes equal or greater
to the path returning (2,0) at 0x171fd85. A selected in-range row with
successful conversion passes 0x171fe82 to 0x171ff45 and reaches the
constructor at 0x17201a5. The constructor sets (1,0) at 0x16ef5cb.

The polls detect pending (4,0) and remap the error (3,0) to (4,0).
The successful (1,0) survives. Builder 0x22d5be0 copies the 0x230 bytes
twice and calls 0x260bf60 at 0x22d5d81. There (4,0) leaves the result
path. The writer names `result` at 0x260c0d2, checks for an indirect
(3,0) representation at 0x260c108, then tests (2,0) for `null`.
The direct (1,0) path passes the same r14 as rdi to **0x22e0590 at
0x260c155**. This edge is independent of either array reader.

**Block.** Both call 0x2a0b330. The flag at future +0x118 is saved
at +0x12b and passed at 0x2a0b784 via 0x64e2258 to 0x1720370.
Nonzero at 0x1720713 selects the full projection. Its 0x1720bf7 call
constructs each item, copied at 0x17208d4 with stride 0x230. The vector
gets tag 0 at 0x1720ead. Zero flag gives tag 1 at 0x1720c85.
The 32-byte union at stack +0xd0 moves to +0x10b0, offset +0x370
within +0xd40. The 0x390-byte copy at 0x1721069 includes that union.

Builder 0x22d0ca0 takes its 0x3c0-byte result at rdx+0x10 and calls
0x260aba0. Populated replies reach 0x299e250 at 0x260ad6d.
The `transactions` field at 0x299e350 passes the union to 0x25a4460.
Tag 0 tail-jumps at 0x25a450e to 0x255bc60 with vector +8. Tag 1
tail-jumps at 0x25a44f6 to 0x25383b0, whose element calls go to
0x298c550. Tag 2 skips this field at 0x299e347.

**System list.** Both call 0x2a0b970. Its 0x2a0bdc8 call reaches
0x232dff0, which calls the constructor at 0x232e5e3 and appends
0x230 bytes per successful item. The returned 24-byte vector goes to
result +8 under tag 3. Only those first 32 live bytes of the 56-byte
result are tracked. Builder 0x22d84e0 takes them at rdx+0x10 and calls
0x260afa0. Under `result`, the inline vector bypasses the indirect and
null niches at 0x260b11d and 0x260b129. Call 0x260b181 reaches 0x255bc60.
For both array families length zero skips all elements. First and later
items call 0x22e0590 at 0x255bc98 and 0x255bce0.

### Typed grouping and formatter links

Signed relative tables 0x47ed18, 0x47ed2c and 0x5ea76c select the
same internal tags in the indexed, block and system projections.
Constructor 0x16ef450 copies 0x1b0 bytes to transaction +0x50.
Adapter 0x22e0590 passes +0x50 to 0x22b32a0, then moves the tag and
0x188-byte tail to stack +0xc0. Call 0x22e080e passes stack +0x90 to
0x299df00. Call 0x299df3c passes +0x30 of that object to 0x22d9da0,
which uses 0x22b32a0 again. Its tag-preserving arms and both writer
tables use index tag−3 for tags at least 3, otherwise index 3.

| Type | Internal | 0x5e95f8 | 0x5e960c | Writer | Fee / priority key loads |
|---|---|---|---|---|---|
| 0 | 3 | 22d9dea | 22da045 | 2988400 | neither direct reference |
| 1 | 4 | 22d9fd0 | 22da414 | 298a150 | neither direct reference |
| 2 | 5 | 22d9e9a | 22da1d2 | 2989880 | 2989948 / 2989975 |
| 3 | 2 | 22d9ef2 | 22da314 | 2989ad0 | 2989da3 / 2989dd0 |
| 4 | 7 | 22d9e42 | 22da0d6 | 2989610 | 29896db / 2989708 |

Type 3 wraps the tag-2 object as (3,pointer) at 0x22da314.
0x2989b00 dereferences it. Inner tag 2 takes the fallthrough at
0x2989b0b, then 0x2989b35 reaches 0x2989d35 on success. This selects
the second pair of key sites in that FDE. The other pair is unnecessary
for the selected projection.

The keys at 0x6018e8 and 0x6018f4 have lengths 12 and 20 decimal.
Types 2 and 4 use 0x250e8f0 and type 3 uses 0x262d460. Both pass
the key to 0x25bf160, pair a 16-byte value with callback 0x29fcf00
at 0x250e998 / 0x262d502 and call through 0x64df6f0 to 0x1680500.
The descriptor at 0x6021e2 selects the first argument, index zero
at 0x1680640. The call at 0x1680666 reads its callback at +8.
Successful formatting returns to the quoted string helper at
0x250e9d6 / 0x262d540. Quantity encoding is separate work.

## Application and limits

At the baseline, `src/evm-rpc/src/handlers.rs` routes ordinary hits
and full block items through `format_tx_json` to `format_tx_at`,
which omits the stored caps. This supports exposing both on those
typed rows when the source representation supplies the pair. System
wire rows already use a separate formatter. The source-only fallback
for prebuilt system rows has no independently established target branch.
No Rust edits, builds, runtime comparisons, identity or gate changes.

The [miss trace](../RE-011-evm-tx-hash-miss-115/), [uncles trace](../RE-012-node115-i11361-uncles/),
[block projection](../RE-011-evm-block-projection-115/), [constructor](../RE-011-evm-rpc-transaction-16ef450/)
and [system projection](../RE-011-i3922-system-tx-builder-115/) supplied leads.
[Receipt pricing](../RE-011-i3922-receipt-effective-price/) concerns a different field.

This is a selected static path argument assuming admitted rows, ordinary
returns, SysV preservation, standard memcpy and no hidden alias writes
to the result. Origins label positions including padding, without inferring
initialized values. CFG checks establish directed paths with selected
guards, without modeling every branch condition, alias, error, helper or
scheduler state. No claim that all transaction types occur in the archive.
The type 0/1 negative check covers direct references to the two key
addresses within those writer FDEs only. No captured execution. Next check
the source formatter against independent typed field vectors including
zero and wide caps, keeping receipt pricing separate.
