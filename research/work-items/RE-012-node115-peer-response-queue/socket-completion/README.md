# RE-012 #3927 · From readiness to the connected queue endpoint

Node-runtime Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6aca1fa61b1670d3cccded2306cab3b8c9ebf16a. Change types: non-ui.

Proof of change: [prior poll](../registration-resume/README.md)
left both error disposal and successful transfer open. Independent MIT
Rust src/node115-peer-queue/connect/registration/completion.rs joins
FirstPoll to those outcomes on the single IPv4 address path. Only
normal helper returns and simulated effects. No target execution or I/O
against sockets.

## Evidence

Runtime logs: offline.log contains tool identities, seven FDE hashes,
focused disassembly with bytes (text VA minus 4096), import and relative
relocations, and port data (file offset equals VA). At 0x2b138dc the
sentinel -1 takes a nonreturning edge. Otherwise getsockopt(fd,1,4)
receives a zero int and length 4. Only return -1 selects errno. Other
returns select the int, with zero transferring ownership. Both error
sources put the low 32 bits in the upper half of a word tagged 2.
Readiness byte 2 skips that conversion and uses the original error.

At 0x2b13947 cleanup calls 0x26ead80. It replaces +0x18 with -1
before testing the old fd. A live fd moves to stack+12. With a valid
driver, registration byte zero selects word 1 pointer +0x240, nonzero
selects +0x160. Helper 0x2a00a30 loads epoll fd at another +0x40
and calls epoll_ctl with operation 2, the saved fd and null event.
The model represents this entire removal helper by one request. On
normal return any helper error disposal precedes close at 0x26eadd9.
The caller reloads -1 and skips its own close before 0x2abbe70.
For an already absent fd on readiness failure only release remains.
State 1 also bypasses 0x2ac8b40 disposal. As in
[connect ownership](../connect-ownership/README.md), the exhausted
path converts a nonzero error at 0x2b786dc. A zero control instead
reaches 0x2b7842f, where this projection stops.

On success the [initial input](../first-connect/README.md) is still
available via +0x20. Its zero tag selects 0x2b7874b. The relocation
at 0x64e7540 selects 0x4784d00. RSI points to the transferred record,
EDX receives the key without swapping and ECX the host port 4001.
The callee saves those arguments and copies 32 bytes. Rust exposes
only the three words and descriptor of that record, excluding padding.

## Reproduction and limits

Test results: 30 tests per profile including draw through pending to
success, formatting and strict Clippy passed. 3,600 scripted traces
per profile agreed, including 216 transfers, 864 option errors and
360 errno cases. Repeated prefixes count unused inputs. Out-of-contract
values including -2 and tag 256 test predicates only. G/E/D/X/R encode
option, errno, removal with little-endian offset, close and release.
C carries IPv4 octets and little-endian port. F carries a little-endian
error. I/M/P denote invalid fd, missing error and pending. 34 operand
mutations rejected. Prior replay changed only registration.rs digest.
Run at this increment from root with unchanged lockfile

~~~sh
p=research/work-items/RE-012-node115-peer-response-queue
q=$p/socket-completion
python3 -B "$q/check.py" | sed 's/ *$//' | diff - "$q/offline.log"
bash "$p/draw/test.sh" | diff - "$q/test.log"
cargo clippy --offline --locked --all-targets --manifest-path src/node115-peer-queue/Cargo.toml -- -D warnings
python3 -B "$p/registration-resume/check.py" | sed 's/ *$//' | diff -U0 "$p/registration-resume/offline.log" - | tail -n+3 | diff - "$q/replay.diff"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

No masks, compiler identity, window or gate claimed. Excludes concurrent
driver internals, disposal internals, cancellation, unwind and other
address families. Next trace the constructed record through 0x2b67e50
and distinguish deadline versus connect completion.
