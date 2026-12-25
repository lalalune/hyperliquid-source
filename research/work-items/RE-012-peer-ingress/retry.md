# RE-012-peer-ingress · Retry after failed snapshot transfer

Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `4c3866b588426a19126b571b0d541195fd334746`. Component hl-node.

## Question

On the base, a bad greeting advances to the next configured root. The
first admitted greeting exhausts the whole operation if a later page
is missing or the paired root disagrees. Does #115 have a retry path
for these failures?

## Observations

[Linked disassembly](retry-target.txt) uses GNU objdump `-wd -Mintel`
over the FDE starting at 0x2ad7140, with selected instructions retained.
The [page receiver](../RE-012-node115-gossip-evm-receive/README.md),
[join](../RE-012-node115-gossip-joined-digest/README.md) and
[queue](../RE-012-node115-nonvalidator-mode2-startup-route/catchup-queue/README.md)
establish the input and output roles.

* On the page error arm, 0x2ad9a81 sets tag 0x3e. The reload at
  0x2ad9d94 puts the tag in bpl. The comparison at 0x2ad9e70 takes
  non-0x44 to 0x2ada0fe. After the detach call at 0x2ada121 this path
  releases the stream at 0x2ada25a and jumps to 0x2ada4e7.
* On the separate join error arm, 0x2ad9fd5 tests the result tag.
  After the directory check and possible removal at 0x2ada402,
  0x2ada414 reloads the original tag. The stream release at 0x2ada4be
  precedes the common comparison at 0x2ada503.
* For these errors 0x2ada507 branches to 0x2ada600. At 0x2ada676
  r13d becomes 3. This selects the error arm at 0x2ada7d1, with
  the ordinary diagnostic path reaching 0x2adaa0c and 0x2adac38.
  When the byte at +0x56 differs from 1, 0x2adac63 selects
  0x2adbc85 directly. That site loads 0x4014000000000000 (5.0)
  before calling [the delay poll](../RE-012-node115-listen-bind-delay/README.md)
  at 0x2adbca9. The ready paths at 0x2adbcbd, 0x2adbcca and
  0x2adbd09 return to selection at 0x2ad7790. This demonstrates a
  retry route. Alternate branches, logging, lock contention and native
  task scheduling remain outside this projection.

## Inferred integration

`src/hl-node/src/observe/bootstrap.rs` is marked as inferred in full.
Use a fresh connection and repeat both admission and paired restoration
on each attempt. The selected socket owns the complete page stream.
A failed attempt drops that socket and its return listeners before the
next wait. Reuse the release and signer policy chosen at startup.
The reconstructed native receiver reports EvmKvsRead for local database
errors too. Track whether the input callback failed so a storage fault
stops startup. The retry set after admission includes bad page input,
state decode, height, chain and ABCI digest errors. The directory must
be absent before retry. Never reuse another writer's output.

One shuffle pass and a synchronous five-second wait between attempts
are CLI policy. There is no sleep after exhaustion or success. No
queue, consensus, wire, database or hash code changed. No byte match,
normalization or progress credit.

## Evidence

Change types: non-ui

Proof of change: The new test uses separate TCP connections to a
loopback sender with a test-only quorum decision. A dropped connection
after one valid row, an empty batch, and an empty checkpoint produce
three independent failures. In particular, the empty checkpoint would
match the expected root if the first transfer's row survived. The fourth
connection publishes the valid pair. The test observes four distinct
selections, eight list checks and three five-second wait requests.
It also exercises exhaustion, local bind failure, a missing parent and
a competing writer. Production still rejects synthetic empty lists.

Runtime logs: [macOS application, Python, queue and public checks](retry-checks.log)
and [Linux x86-64 guest](retry-linux.log). All 181 host application
checks, 16 Python tests and 33 Linux guest checks passed. For the Rust and Python
commands and guest setup see [receipt.md](receipt.md). Both existing
catch-up traces reproduced exactly with Capstone 5.0.7. Compile
`catchup-queue/check.rs` in the mode-2 packet at opt-level 0 and 3,
linking the same debug hl-node archive. Both drivers matched all
792 projected selections. The drivers cover the existing queue.
The application tests cover the new retry wiring.

The macOS binary authenticated Testnet index 1340, hardfork 1634 and
the signer policy. With both listeners enabled, one bounded startup
connected to each root in turn. The second TCP connection completed
5.132 seconds after the first failure. Neither returned a complete
state greeting. No callback was logged and no directory was created.
The live cause is unknown. The Linux guest received status at
827417676 and 827418184. Its separate block tests used only loopback.
No captured program ran. Public block delivery and chain state parity
remain unverified. Logs replace public peer IPs and build paths, and
elide repeated synthetic freeze warnings.
