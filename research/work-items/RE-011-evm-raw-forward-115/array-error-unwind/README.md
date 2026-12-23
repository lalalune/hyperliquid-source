# RE-011 #3922 RPC array number error ownership on unwind

Linux x86-64 node #115 evm-rpc, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c274a45e2bd9d8a73ee7f8349486d9db7c7584f3. Static ELF VAs only.

## Reproduce

From repository root with Python, GNU binutils and rustc versions in offline.log.

    p=research/work-items/RE-011-evm-raw-forward-115
    for x in array-number-position array-error-unwind; do
        python3 "$p/$x/check.py" >work/i3922-replay.log && cmp "$p/$x/offline.log" work/i3922-replay.log || exit 1
    done
    (cd "$p/array-error-unwind" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: The preceding array-number-position comparison left two
different drop destinations. Here the actual exception tables connect those
destinations to protected calls, including the nested dynamic destructor.
The registry already compares 0x1704680, 0x1704360 and 0x5c537a0 as rust-core
drop glue. No new window or gate requested.

Runtime logs: offline.log includes FDE headers, CIE, raw LSDA bytes, decoded
half-open VA ranges, landing pads and action indices, direct and indirect
edges and the three full drop bodies. See ../array-number-position/offline.log
for all four caller disassemblies. The zPLR CIE uses signed PC-relative
LSDA offsets. Its personality slot resolves through 0x64efa28 to 0x5cad7b0.
The 0x16ffc80 and 0x5c50df0 tables match byte for byte, as do 0x17009c0
and 0x5c52670. The call to 0x5c56920 and, where present, the overflow
call through 0x64df520 share a cleanup pad per reader. The normal tail
transfer to 0x5c54800 leaves this protection. The pad passes the saved
second argument to the drop and resumes via 0x63f0a50. The drop call itself
has a separate action with filter -1 and pad calling 0x1680cab, consistent
with double panic termination.

Tag zero releases +8 with nonzero size from +16. Otherwise only low dword
one continues, via 0x1704360 or inline. Of the four low-bit cases of the
+8 word only one (bits 01) dereferences the word minus one as a wrapper.
Its first two words give data and vtable. A non-null vtable slot zero
is called with the data pointer. Both its normal and exceptional exits
release nonzero-sized data, then the 24-byte wrapper. Size and alignment
come from vtable +8/+16. EDX is zero unless alignment exceeds size or 16,
when it is the trailing-zero count. All nine release sites resolve via
0x64df4a0 to 0x635de30. Inferred Message and Io variants agree with
registered labels. Numeric tags 5, 13 and 14 bypass payload release.

Test results: 6/6 LSDA records, 22/22 call-site rows, six altered landing
offsets rejected. Previous position log reproduced. No normalization or
target execution. No new Rust build claim. An exploratory local enum
with a release shim produced 45 and 170 bytes versus 44 and 206 and
was not used for attribution. Dynamic vtable identities, personality
behavior and allocator internals remain open. Next compare independent
compiled Rust reader wrappers including their exception tables.
