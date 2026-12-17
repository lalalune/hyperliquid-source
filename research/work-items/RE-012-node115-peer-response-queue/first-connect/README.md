# RE-012 #3927 · Queue selection through the first IPv4 connect argument

Node-runtime Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7c745a0cee63c8f1dbcfc7438c8fa7d1fb681c6c. Independent MIT Rust
in src/node115-peer-queue/connect.rs and lib.rs, unchanged Cargo.lock.

Change types: non-ui

Proof of change: Previously the queue model ended at the deadline. The
[transport analysis](../../RE-012-tcp-context-port-115/README.md) mapped
the indexed port to connect. This binds the queue caller to **index zero**
and follows the selected payload into the same argument.

## Evidence

On ordinary builder return the [prior copies](../connect-deadline/README.md)
map state+0x150 to output+0x70. The zero word at 0x2cc5114 (+0x2cd)
therefore supplies both selector and initial poll state at +0x1ed/+0x1ee.
Two 0x550 memcpy calls move output via stack+0x7d0 to state+0xb38.
0x2cc52bf passes this address to 0x2b67e50. Table 0x604ac4 entry zero
lands at 0x2b67edf. Flags move as a word to +0x1e8. EAX retains
the four key bytes through the jump to 0x2b6804e. ECX indexes the
u16 at 0x607018 (4001), independent of the timeout mode.

The zero tag, key and port at +0x70/+0x72/+0x76 are copied to +0x1f8.
The zero byte at +0x2e0 dispatches via table 0x604c10 to 0x2b78313.
Tag zero skips the 4, 3 and 2 edges. The key moves via +0x6a, +0xca,
+0x72 and stack+0x42 to argument+2 of 0x475b2e0. After nonnegative
socket return the IPv4 branch rotates only the port, stores family 2,
copies the key and zeros the remaining eight bytes within length 16.

Test results: 24 tests per profile. The probe joins draw, slot publication,
attempt, deadline and first poll. For 65,536 synthetic flag pairs per build
it agrees with the static projection including two draw choices, asymmetric
keys and all 16 argument bytes. Nonboolean bytes exercise machine predicates
only. All 29 selected instruction mutations rejected. Prior deadline replay
agreed exactly. Dispatch replay only changed the module root hash, recorded
in dispatch.diff without replacing historical logs.

Runtime logs: offline.log includes toolchain, source hashes, four FDE hashes,
selected VA bytes (text file offsets VA minus 4096, tables identity),
relocations and raw sample records. test.log excludes timings. Only Rust
probes and tests ran offline. Normal helper returns and no alias mutation
assumed. No masks, compiler byte comparison, registration or gate requested.
Socket errors, timer fallback, TLS effects and resumed states remain open.

## Reproduce

From repository root at this revision with Python, Capstone and GNU readelf

~~~sh
p=research/work-items/RE-012-node115-peer-response-queue
q=$p/first-connect
python3 -B "$q/check.py" | sed 's/ *$//' | diff - "$q/offline.log"
bash "$p/draw/test.sh" | diff - "$q/test.log"
python3 -B "$p/connect-deadline/check.py" | sed 's/ *$//' | diff - "$p/connect-deadline/offline.log"
python3 -B "$p/dispatch/check.py" | diff -U0 "$p/dispatch/offline.log" - | sed -n '/^[-+]lib.rs /p' | diff - "$q/dispatch.diff"
cargo clippy --offline --locked --all-targets --manifest-path src/node115-peer-queue/Cargo.toml -- -D warnings
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Next resolve which socket and connect return paths transfer descriptor ownership.
