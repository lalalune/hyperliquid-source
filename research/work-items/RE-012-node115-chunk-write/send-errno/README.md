# RE-012 #3911 | Does an interrupted send retry the rest of a TCP frame?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Control base `3c6247f897a87e8b44e247e16845c11f529dedf7`.
Patched checks on `32ae9717e374e514260bffa208c1795574742026` with the
source and lock hashes in [offline.log](offline.log). Both affected crates
were unchanged between bases.

## Static observations

[target.log](target.log) uses ELF VAs and raw operands. FDE ranges bound
inspection. The [parent packet](../README.md) traces the queued call at
`0x5a7fe1a` through `0x5ab2e60` and automatic mode at `0x5ab358f` to
`0x5ab6ce0`, then `0x5ab6d5e` to `0x5ab5be0`. The charge at `0x5ab6796`
precedes the send helper call at `0x5ab67ec`. A short positive result
advances the pointer and reduces the length, looping to `0x5ab67d0`
below the charge.

On send failure the [helper](../../RE-012-send-readiness-state-115/README.md)
packs errno in the high word with tag 2. Table `0x94c7a4` routes that tag
to `0x5cdf1ca`. Signed offsets from `0x94c7b4` select the arm for errno
minus one. Of 122 entries only Linux EAGAIN (11) reaches `0x5cdf243`
(`b0 0d c3`), which passes the test at `0x5cdfd63` for another readiness
poll. EINTR (4) reaches `0x5cdf24c` (`b0 23 c3`). The unequal branch
returns tag 1 and the packed error via `0x5cdfdfc`. Only tag 2 suspends at
`0x5ab683e`. Tag 1 reaches conversion at `0x5ab6854`. A nonzero error
at `0x5ab69ef` bypasses selection of the next chunk.

## Evidence

- Change types: non-ui
- Proof of change: The synchronous TcpClient uses FramedTcpStream::send_bincode then send_bytes. Its shared metered and unmetered writer called FrameSender::write_all, which retried EINTR. With a two-byte partial header, errno 4 and a succeeding fallback, the base requested [8, 6, 6] and returned success. The socket path now requests [8, 6], returns the original error and skips flush. The existing client error path clears the connection. The metered test charges only the first 4,000,000 bytes of a 4,000,001-byte frame. Generic write_frame and FrameSender::write_all retain their documented host retry policy.
- Test results: [Negative](negative.log) has two failures out of six with the new tests alone. [Patched](offline.log) has 33 debug passes and six release passes. Controls include errno 11 and 32, short success, zero progress, flush failure, chunk deadlines, queue recovery and the existing socket poll errno sweep. The first release log occupied Cargo's release directory name. Moving that log under work/ and repeating the run resolved it. The first manual arm estimate failed the table check. The signed offset 0x5392a98 gives 0x5cdf24c.
- Runtime logs: The linked logs retain Cargo output from Running onward, omitting compilation warnings. All I/O fixtures were in memory. No captured execution or connections.

## Reproduction

Run in Bash from the repository root after make index fde-index. The
read-only trace strips objdump's nearest-symbol annotations. Table VAs
equal file offsets and code VAs subtract 0x1000 per PT_LOAD.

```sh
set -eu
n=artifacts/node/115/hl-node
echo 'RE-012 #3911 Linux x86-64 node #115'
sha256sum "$n"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
objdump --version | head -1
readelf -lW "$n" | grep LOAD
readelf -rW "$n" | grep -E '^00000000064(eb088|dffc8) '
grep -E '^0x(5a7f6f0|5ab2e60|5ab6ce0|5ab5be0|5cdfc90|5cdf1b0)\s' work/index/node-115-fde.tsv
objdump -d -w -Mintel "$n" --start-address=0x5a7fe1a --stop-address=0x5a7fe27 |grep '^ ' | sed 's/ <.*//'
for range in 5ab2edc:5ab2eee 5ab3406:5ab340f 5ab358f:5ab359a 5ab3653:5ab365f 5ab6d5e:5ab6d63 5ab6796:5ab679b 5ab67d0:5ab6859 5ab69ef:5ab69f8 5cdfcf0:5cdfd0e 5cdfd39:5cdfda3 5cdfdfc:5cdfe11 5cdf1b0:5cdf1e9 5cdf243:5cdf246 5cdf249:5cdf24f; do
  objdump -d -w -Mintel "$n" --start-address=0x${range%:*} --stop-address=0x${range#*:} | grep '^ ' | sed 's/ <.*//'
done
objdump -s --start-address=0x94c7a4 --stop-address=0x94c7e0 "$n" | sed 's/ *$//'
grep -E 'pub const (EINTR|EAGAIN):' src/net-utils/vendor/libc-0.2.191/src/unix/linux_like/linux_l4re_shared.rs
python3 - <<'PY'
import struct
with open('artifacts/node/115/hl-node','rb') as f:
    def dest(base, index):
        f.seek(base+index*4)
        return base + struct.unpack('<i', f.read(4))[0]
    assert dest(0x94c7a4, 2) == 0x5cdf1ca
    retry = []
    for errno in range(1,123):
        va = dest(0x94c7b4, errno-1)
        if va == 0x5cdf243:
            retry.append(errno)
        if errno in (4,11,32):
            f.seek(va-0x1000)
            print(f'errno={errno} arm={va:#x} bytes={f.read(3).hex()}')
    print('indices reaching 0x5cdf243 (one-based)', retry)
    assert retry == [11] and dest(0x94c7b4, 3) == 0x5cdf24c
PY
```

Use the commands below on the patched checkout. For the negative run
use the first command after the export on the control base with only
`src/net-utils/src/tcp/send_traffic.rs` from this patch.

```sh
export CARGO_TARGET_DIR=$PWD/work/re012-errno
cargo +stable test --locked --offline --manifest-path src/net-utils/Cargo.toml --lib tcp::send_traffic -- --test-threads=1
cargo +stable test --locked --offline --manifest-path src/net-utils/Cargo.toml --lib tcp::frame_stats
cargo +stable test --locked --offline --manifest-path src/net-utils/Cargo.toml --test tcp_selected_send
cargo +stable test --locked --offline --manifest-path src/node115-owned-frame-send/Cargo.toml --lib --test socket --test adversarial
cargo +stable test --locked --offline --manifest-path src/net-utils/Cargo.toml --features tcp-client --test tcp_polls -- each_wire_chunk write_policy_checks failed_write_charges
cargo +stable test --locked --offline --manifest-path src/net-utils/Cargo.toml --features tcp-client --lib tcp::client::retry_tests
cargo +stable test --locked --offline --manifest-path src/net-utils/Cargo.toml --release --lib tcp::send_traffic -- --test-threads=1
```

## Limits

This fixes an adapter policy. The async Tokio writer and poll_socket
already surface EINTR. Blocking WouldBlock still returns to the host
because a blocking timeout can report it and this adapter has no readiness
driver. TimedExchange and generic writers are outside this change.
The registered 3,053 vs 2,968 byte poll remains unmatched. No new body
comparison, normalization, helper closure, ABI or gate claim. Next check
the enclosing poll's pending-state layout under the pinned compiler.
