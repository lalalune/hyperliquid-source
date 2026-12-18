# RE-008 #3926 · RPC request cancellation at 0x5b279e0

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
This extends the [boxed timeout](../RE-008-i3926-rpc-timeout-5b0aa00/)
by testing its opaque 0xd88-byte Call against an independently compiled
future owning a net-utils TCP client. Static analysis only. No captured
program or probe ran. No acceptance gate changed.

## Observations

The timeout at 0x5b0aa00 jumps to this cleanup at 0x5b0aa2f and 0x5b0aa50
and calls it at 0x5b0aa66. The respective arguments point to offsets +0x70,
+0xe30 and +0x1c38. The earlier packet traces the boxed payload through
three vector drops to 0x5a79730. The replay also checks its references to
node/src/consensus/rpc.rs 218:31 and node/src/consensus/server.rs 481:22.

The complete .eh_frame interval [0x5b279e0,0x5b27ee4) first requires
bytes +0xd80 and +0xd54 to equal 3. Then +0x1b8 selects three waits.

| State | First guard | Helper | Example of a suspended argument |
| --- | --- | --- | --- |
| 3 | +0x598 | 0x5b28d00 | +0x368 at 0x5b27b70 |
| 4 | +0xcf8 | 0x5b270c0 | +0x960 plus 0x40 or 0x50 at 0x5b27cf6 |
| 5 | +0x9a8 | 0x5b26c40 | +0x710 at 0x5b27bf7 |

Other state values skip the waits and still reach the client. In particular
0x5b27d76 passes +0xd8 to 0x5b26b00 and uses the capacity and pointer at
+0x170/+0x178. On unwind 0x5b27eb1 calls 0x5b20230 with that same +0xd8.
The two lifetimes around the write have separate frees, first +0x220,
then +0x1c8. Connect and read share a store at 0x5b27cab. The selected
byte is +0x589 or +0x949. The normal path factors +0x1a8 out of the
capacity and pointer addresses. The landing pads use absolute offsets
within the future instead. The [log](offline.log) gives all edge operands,
compiled symbols, unwind programs, LSDA call sites and negative controls.

## Compiled hypothesis

[request.rs](request.rs) nests a borrowing async block inside a future
owning Client. It uses the repository's real connect, write and frame read
futures, with a generic measured deadline for read. The saved arrays,
placeholder stream accessor, dummy inputs and non-polling wrappers model
storage and drop obligations only. The frame and timer types constrain
the connect, write and read interpretation. The original types, constants,
payload production, poll and response handling remain open.

The table counts one new consensus FDE. Eight supporting rows have zero
additional registry credit here. All nine have identical object and linked
unwind comparisons and no differences outside the listed fields.

| VA | Role | Bytes | Raw equal | Outside fields |
| --- | --- | ---: | ---: | ---: |
| 0x5b279e0 | Request | 1284 | 1160 | 1136 |
| 0x5b28d00 | Connect | 269 | 221 | 213 |
| 0x5b270c0 | Write | 255 | 223 | 215 |
| 0x5b26c40 | Read | 365 | 320 | 309 |
| 0x5b20230 | Client | 92 | 81 | 76 |
| 0x5b26b00 | Optional Stream | 197 | 138 | 133 |
| 0x5b245b0 | Optional Timer | 136 | 117 | 112 |
| 0x5b1cf40 | Sleep | 96 | 80 | 72 |
| 0x5b1f940 | Handle | 43 | 37 | 35 |

[bodies.bin](bodies.bin) contains the unmodified request STT_FUNC.
[census.json](census.json) records the 37 four-byte PLT32 or GOTPCREL
fields, each with addend -4. Placement against the observed target
destinations predicts every byte. The checker binds repeated references
to one symbol and checks linked destinations by address as well as name.
This matters because codegen units can repeat private symbol names.
The close import uses GLOB_DAT at 0x64dfe78. The deeper I/O error,
PollEvented, registration, accounting, Arc and allocator destinations
are boundary bindings here. Their implementations and the whole ELF
are outside the comparison.

The promoted request in unit 1 has two linked references from its
259-byte boxed drop. The standalone 257-byte timeout in unit 0 instead
references the 1260-byte local request three times. Both observations
are replayed. The second build (chain) also keeps the timeout out of line. Its
62-byte Box at 0x5b133d0 now calls the 257-byte timeout at 0x5b0aa00,
which reaches the same 1284 unlinked request bytes through all three
edges. The checker follows the linked calls from the promoted Box symbol
and repeats all nine comparisons. The two callers agree at 49 and 221 raw
positions and at all 46 and 209 positions outside fields respectively.
Neither adds coverage. The vector and higher callers still have separate
evidence. A combined poll and cancellation implementation remains open.

## Reproduction and controls

Run at the repository root with rustc 1.95.0, LLVM 22.1.2, Python 3.12.3,
pyelftools 0.33 and Capstone 5.0.7. Reference tree 00d73bbac5.
The MIT probe reuses the timeout packet's outer generic shape and
batch 18's allocator adapter. The locked offline net-utils build enables
channels and tcp-client. The static linker tolerates unresolved allocator
imports. build.sh gives all compiler options. Four codegen units retain
the separate boxed instantiation. The opt-level 2 build uses a tail
duplication threshold of four and argument promotion to reproduce the
three wait helpers together.

```sh
set -eu
p=research/work-items/RE-008-i3926-rpc-call-5b279e0
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in 1 2; do
    d=work/rpc-call-5b279e0-$i
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" > "$d/result.log"
    cmp "$p/offline.log" "$d/result.log"
    sha256sum "$d"/{probe,chain}/main.main.*.1.rcgu.o "$d/result.log"
done
objdump -d -Mintel --start-address=0x5b279e0 --stop-address=0x5b27ee4 artifacts/node/115/hl-node
```

Both builds produced object e91bd05c2d5c1b383d74994663f480af3d4499b3c9621c196803b7728ff161f6,
chain object d13ebd8b88a694dee3e9465d9de844df09d97f24c5c5029cf33786a47a277e54
and log 974ff478ddbcfb15c6c63e3399cfe71ed69df370cbaf53863afa432363489afc.
Initial capture used the same checker with --record. Leaving optional
stream inlining to LLVM yields 1224 bytes. Growing the 80-byte storage
to 88 preserves the extent and field positions but changes bytes 7 and
23. For each compared body the replay rejects both one-byte extent
mutations and a one-bit change at every position, checking field
destinations separately where the mask applies. No padding is masked.
