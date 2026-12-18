# RE-008 #3926 — What owns the cleanup at 0x5a5ba50?

Consensus, Linux x86-64 node #115, ELF VAs in `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 4ddc99e94e plus the channel-init and rpc-update packets.
Supporting comparison of the complete FDE [0x5a5ba50,0x5a5bacb). No gate change.

## Ownership

At 0x2af28dd the caller containing the server.rs 83:40 Location uses
slot 0x64e74b0 to reach 0x5a79040. This constructor references
`forwarded in msg` and requests a 152-byte box at 0x5a79242. It loads
`in_msg forwarder` at 0x455570 and the table at 0x64b8df8 before the
call through 0x64e1750. The table resolves to four words
`[0x5a5ba50, 152, 8, 0x5a35480]` after RELATIVE relocations.
0x5a35480 calls the destructor at 0x5a35dbe and 0x5a35f1c.
The constructor's box allocation error call at 0x5a792ee has a
landing pad at 0x5a792fb calling the same destructor at 0x5a79306.

The destructor calls 0x5a3b0b0 at +0, decrements the reference at +8
with slow path via 0x64e6eb0, calls 0x5a3aaf0 at +32 and tail jumps
to 0x5a56e20 at +112. The LSDA routes the first call to offset 65
and the Links call to offset 60. The counter slow path at offset 26
has no such entry. A second exception during cleanup reaches offset 117.

## Reconstruction and controls

The [earlier negative](../RE-008-node115-consensus-composite-drop-5a5ba50)
remains valid for its 128-byte candidate. The table now constrains the
capture size to 152. The MIT [Rust model](server.rs) captures a Tokio
Task receiver, a shared counter and a label individually, then a pair
of 40-byte outputs and a final 40-byte Task output. It uses the batch
17 message layouts and allocator. The compiler emits a FnOnce table
with the same size and alignment. Both the prelink relocations and
linked pointers bind its destructor and call shim. Capture names,
payloads and FnOnce are inferred. The body only borrows the captures,
and the external spawn boundary is opaque.

| Build | Destructor bytes | Unwind observation |
| --- | ---: | --- |
| Four codegen units, ThinLTO threshold 50, forced imports | 123 | All five target sites match |
| Same source and threshold, ordinary imports | 128 | Extra (26,6,60,0) entry around the counter release |
| Forced imports, capture input as one value | 83 | Outlined input drop |

All three have 152-byte captures. The 128-byte control has the same
nine symbols in order with its final five operands shifted by five
bytes. This isolates the extra landing pad in this experiment. It
does not establish the original compiler flags.

[bodies.bin](bodies.bin) is the untouched STT_FUNC. [census.json](census.json)
records 91/123 raw equal, 87/87 outside six PLT32 and three GOTPCREL
fields of width four and addend -4. Placing them at the observed edges
predicts all bytes. [offline.log](offline.log) includes hashes, symbol
roles, raw differences, vtables, CIE digest, CFA and LSDA. The checker
compares object and linked code and unwind, checks local call targets
and rejects truncation, extension and one bit flip at every offset
through byte comparison or destination validation.

This packet registers no window. The coordinator reported a concurrent
transport registration for the same destructor at 0x5a5ba50. The constructor measures 522 versus
824, the call shim 57 versus 2760, receiver 80 versus 482, Links 147
versus 240 and output 84 versus 222 in this build. Their joint identity,
allocator and spawn semantics, runtime behavior and whole-ELF placement
remain open.

## Reproduce

Run at repository root on Linux x86-64 with rustc 1.95.0, LLVM 22.1.2,
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. [build.sh](build.sh)
uses locked offline Tokio 1.53.1 dependencies. The inspection link
permits unresolved externals. Forced imports emit diagnostics on external
declarations including the allocator. Both builds exit successfully.
Neither the capture nor the probes are executed.

```sh
set -eu
p=research/work-items/RE-008-i3926-in-msg-drop-5a5ba50
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in 1 2; do
    d=work/in-msg-drop-5a5ba50-$n
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" >"$d/replay.log"
    cmp "$p/offline.log" "$d/replay.log"
done
objdump -d -Mintel --start-address=0x5a79040 --stop-address=0x5a79378 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5a5ba50 --stop-address=0x5a5bacb artifacts/node/115/hl-node
```
