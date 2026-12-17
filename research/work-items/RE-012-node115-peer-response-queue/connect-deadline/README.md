# RE-012 #3927 · Connection input and checked deadline

Node-runtime Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 73d465ae9172574dbbb774c19cbab9dfcafd4e6d.
Independent MIT Rust src/node115-peer-queue/attempt.rs with existing lockfile.

## Evidence

Change types: non-ui

Proof of change: The previous slot model stopped before 0x2cc501d. On
normal return from release the caller reloads the four current bytes and
two adjacent flags. The input bearing gossip_server_connect_to_peer at
+0x180 gets the key at +0x2c0 and flags at +0x2cf and +0x2d0. Four
0x4e0 memcpy calls carry this region from state+0x150 via state+0x638,
stack+0x16b0 and stack+0xec0 into builder output+0x70. This places the
key at output+0x1e0 and flags at +0x1ef. Other fields are excluded.

At 0x2cc50bf only the first flag chooses the binary64 constant. Nonzero
skips the 5.0 replacement and retains 60.0. For these integral values
0x15ed960 shifts out the significand fraction, leaving zero remainder
for multiplication by one billion. The seconds/nanoseconds pair passes
via rsi/edx at 0x2cc5265. The earlier sample at 0x2cc5201 goes to
+0xb28. Builder 0x2b14520 calls clock_gettime through 0x5c842e0 again
with clock ID 1. Positive delta makes the sign test false, leaving signed
overflow as the branch to 0x2b1457e. Normalized nanoseconds cannot carry
here. On ordinary timer construction the sum at stack+0x78 reaches
output+0x60. None exposes the fallback edge only.

Test results: 23 tests per profile including 65,536 flag pairs. check.py
extracts the load/store offsets and widths and decodes the constant bits.
A static arithmetic model compares 256 key/flag projections and 1,280
deadline results per independently built debug and release library against
probe.rs. All agreed, including both overflow thresholds. Twelve operand
mutations rejected. Values beyond boolean flags test the machine predicate
without asserting reachability.

Runtime logs: offline.log includes selected VA disassembly, four FDE hashes,
toolchain, relocations, constants, sample rows and full output digests.
Text file offset is VA minus 4096, data here uses identity offsets.
Disassembly strips trailing spaces. test.log omits timings. Only independent Rust ran. No masks, byte identity,
registration or gate request. Timer context errors, overflow helper body,
remaining copied fields and poll behavior stay open.

## Reproduce

From the repository root at this change run

~~~sh
q=research/work-items/RE-012-node115-peer-response-queue/connect-deadline
python3 -B "$q/check.py" | sed "s/ *$//" | diff - "$q/offline.log"
bash "$q/../draw/test.sh" | diff - "$q/test.log"
cargo clippy --offline --locked --all-targets --manifest-path src/node115-peer-queue/Cargo.toml -- -D warnings
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Next identify the first poll that consumes the copied key at output+0x1e0.
