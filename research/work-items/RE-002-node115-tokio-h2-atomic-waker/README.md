# RE-002 #3929 · H2 ping wakeup in node #115

Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The prior HSE census retained 15 complete 398-byte cleanup candidates for `h2::proto::connection::ConnectionInner` and a 1,214-byte `PingPong::recv_ping` candidate. All 16 had six differing bytes outside the compiler relocation records. They are at offsets 132–137 in cleanup and 276–281 in the ping handler. Each interval contains the release of the atomic waker's WAKING bit.

## Version comparison

Rebuild the published-crate harness in `RE-002-i3929-h2-tracing-log-census` twice with the lockfile here, then compare with a clean build using its original lockfile. Both profiles use rustc 1.95.0, release ThinLTO, checked overflow, h2 0.3.26, hyper 0.14.29 and futures-util 0.3.31. The program and manifests are unchanged. Cargo changed futures-core and futures-channel from 0.3.34 to 0.3.31. Both changes are needed for this lockfile because futures-channel 0.3.34 requires futures-core 0.3.34. The test checks the exact files and rejects unrelated package changes.

In the h2 source, `proto/ping_pong.rs` wakes the pong task in both `UserPingsRx::drop` and the user ping acknowledgement path. In `futures-core/src/task/__internal/atomic_waker.rs`, the earlier `fetch_and(!WAKING, Release)` compiles to `lock and`. Version 0.3.34 uses a swap to WAITING and emits `xor` and `xchg`. Recompiling with the earlier lock resolution produces the first instruction in all 16 comparisons. Recompiling with the previous census resolution reproduces both old compiler bodies exactly. The new result supports this implementation of the wakeup. The precise lockfile of the original node remains unknown.

At 0x17a5b10 the comparison separately checks the instruction references to “recv PING USER ack”, the pending-pong assertion and the shutdown-ping message. The 15 cleanup sites contain the same compiler code for client and server types, so the peer type at each site remains ambiguous.

## Results

| Candidate | FDEs | Earlier raw bytes | Current raw bytes | Outside relocation fields |
|---|---:|---:|---:|---:|
| ConnectionInner cleanup | 15 | 5,247 | 5,337 | 5,250/5,250 |
| PingPong::recv_ping | 1 | 1,030 | 1,036 | 1,034/1,034 |
| Total | 16 | 6,277 | 6,373 | 6,284/6,284 |

The total extent is 7,184 bytes. 811 raw object bytes still differ inside 225 relocation fields. No complete FDE is raw-equal. The current and previous local executables were checked separately, including all 11 emitted cleanup copies and the ping handler in each build. None of those linked copies matches an entire target function. No target-derived placement is used.

`bodies.bin` contains the two unmodified Rust compiler sections. `records.json` retains every copy's relocation records, the original negative comparison and the current raw differences. `local-link.json` records both local links and their unmasked differences. Every individual non-relocation byte flip and every omission of a field fails verification.

## Offline replay

Use rustc 1.95.0, an offline Cargo cache for both lockfiles, GNU readelf, Python 3.11 or newer, Capstone and pyelftools. From the repository root run

```sh
packet=research/work-items/RE-002-node115-tokio-h2-atomic-waker
scratch=$(mktemp -d)
for tag in a b
do
    python3 -B "$packet/compare.py" --build --target-dir "$scratch/new-$tag" \
        --negative-dir "$scratch/old-$tag"
done
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

The recorded run used two clean candidate roots and one shared, separately built negative root. To inspect environment-specific output, pass `--output-dir` with a fresh path. The compiler and linker complete before the target comparison. Neither the local executables nor the captured node were run.
