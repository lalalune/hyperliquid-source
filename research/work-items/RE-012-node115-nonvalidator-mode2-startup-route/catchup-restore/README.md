# RE-012 #3927 Mode-2 restore on the selected greeting connection

Node-runtime, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 00ac8cea93ad65666081c1530cc6210d0d1b9154. Independent MIT Rust.

## Reproduce

From repository root with the locked application dependencies, Python 3.12,
Capstone 5.0.7 and the tools in tests.log. The optional independent fixture
generator uses the PyPI blake3 1.0.8 wheel in an isolated directory.

    q=research/work-items/RE-012-node115-nonvalidator-mode2-startup-route/catchup-restore
    python3 -B "$q/trace.py" | diff - "$q/trace.log"
    PYTHONPATH=/tmp/mnodeb3 python3 "$q/fixture.py"
    bash "$q/replay.sh"

Only reconstructed code runs with synthetic inputs and temporary checkpoint
storage. The new test opens no sockets. tests.log retains filtered offline
results and source hashes. before.log records the disconnected entries.

## Evidence and implementation

ELF VAs in hex. trace.log records FDE bounds, file offsets, raw instructions,
relocated targets and eleven rejected in-memory mutations. This checks
selected operands and branches, without emulating the poll. Follow the
caller and admission evidence in ../catchup-greeting, and the worker and
page interpretations in RE-012-node115-gossip-joined-digest and
RE-012-node115-gossip-evm-receive.

At 2ad867f the destination of the 152-byte memcpy ends exactly at the
vector field +448. The caller stores height at +460 and chain at +959.
The linked comparison branches to 2ad8ea8 on equality. The vector feeds
the worker launch at 2ad8f28. Its handle at +578 survives receipt.
The address of +3b0 flows via +5a8 and +5e0 to R14 at 2ad9366. The
4,000,000 limit goes to +6e8 and is reloaded at 2ad94f8. The join via
64e7388 takes the original height and saved chain. Tag 44 selects
2ada41c and the caller still addresses +3b0 at 2ada4ad before calling
2ab9750. This supports retaining the reader through the join.

Previously CatchUpPeers returned only admitted data. Calling the existing
stream restore would send a second greeting. src/hl-node/src/cli.rs now
accepts one exchange returning a reply and page reader. It shares admission,
worker, checkpoint lifecycle and page accounting with the stream entry in
src/node-runtime/src/connections/{startup,checkpoint,evm_kvs}.rs.

## Results and limits

Both debug builds passed 12/12 selected tests each. The new case in
src/hl-node/tests/gossip_checkpoint.rs uses independently hashed MessagePack
bytes for a one-row tree and three-byte state. A changed blob prevents
reads, an empty batch stops after one read, a different chain removes a
marked checkpoint after build, and a valid join reopens the persisted
value and returns 38 charged bytes. The synthetic provider supplies
trust and decoding. Transport, limit enforcement, timing, actual ABCI
construction and native database effects remain external. No compiled
comparison, masks, registration or acceptance gate. Next bind the
exact-height lookup at 5646a41 before the state builder.
