# RE-012 #3927 · Queue socket to greeting send

Node-runtime, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d79bd67314dbe5a14e01119981b46357c70ba86d. Change types: non-ui.

## Evidence

Proof of change: [socket completion](../socket-completion/README.md)
previously stopped at the constructor arguments. Independent MIT Rust
in src/node115-peer-queue/connect/registration/completion/greeting.rs
now transfers that socket and encodes the first send on normal returns.

Runtime logs: offline.log includes versions, FDE hashes, disassembly
(text VA minus 4096), static data (VA equals offset), relocations and
differentials. 0x4784d00 copies the registered socket and writes the
port at +0x90. 0x2b78783 forwards the first two words and 0x88 bytes.
For the valid connected variant, excluding tags 2 and 3, 0x2b680b1
and 0x2b68286 copy 0x98 bytes to +0xb0 then +0x148. The latter address
becomes sender +16. The [first poll](../first-connect/README.md) saves
flags at +0x1e8. With mode zero, 0x27013e0 calls 0x232b9b0 with that
pair. Capacity three and initial length zero skip all growth checks.
0x2cd8270 appends both bytes verbatim and zero, returning tag 8.
Growth edges converge on the same stores via shared reserve 0x231e050.
The tag unwraps at both levels. Pointer and length pass via +0x210
to +0x238, sender +24 and +32. 0x60556d names the operation.
The sender loads its own binary64 60 even for a five second outer timer.

Test results: test.log records 31 tests per profile. Each offline probe
compares 65536 caller payloads and timeout bit patterns plus 262144
prefixed appends covering all three reserve edges and sufficient room.
Nonboolean pairs test byte preservation only. All 30 mutations rejected.
Prior replay.diff only changes the module declaration file digest.
No target execution, sockets, or external data.

## Reproduce at this revision from repository root

~~~sh
p=research/work-items/RE-012-node115-peer-response-queue
q=$p/greeting-send
python3 -B "$q/check.py" | sed 's/ *$//' | diff - "$q/offline.log"
bash "$p/draw/test.sh" | diff - "$q/test.log"
cargo clippy --offline --locked --manifest-path src/node115-peer-queue/Cargo.toml --all-targets -- -D warnings
python3 -B "$p/socket-completion/check.py" | sed 's/ *$//' | diff -U0 "$p/socket-completion/offline.log" - | tail -n+3 | diff - "$q/replay.diff"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Two clean locked Cargo release builds agree. body.json and compiler.hex
give the complete offset-zero compiler section and three unresolved
reserve relocations. One unmatched extent, 235 bytes vs 248 at
0x2cd8270..0x2cd8368. The build specializes a reserve argument and
allocates registers differently. Do not bind these four-argument calls
directly to the five-argument target. No masks or aligned credit.
Propose extent-mismatch only for this message-specific serializer,
excluding shared allocator code. No gate. Excludes stream metadata,
logging, unwind, framing and actual transmission. Next trace pending
greeting and connection states through the common deadline poll.
