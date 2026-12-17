# RE-012: block sync and restart between `hl-node` containers

- Component: `src/hl-node` image; issue #3929 (RR-07, RR-09).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source: the commit named in the first line of [container.log](container.log).
- Status: delivery check of existing reconstructions. This packet has no new
  target observation and requests no gate. The captured node was not run.

## Question

Earlier container runs started one node with no orders. Does the image, built
offline, execute a fetched block and keep the result when it is killed?

## Result

[container.log](container.log), from [acceptance.sh](acceptance.sh):

1. The follower restores a checkpoint of block 1 with open orders 1 and 2.
2. The seed starts. The follower fetches block 2 from it on ports 3999 and
   4002, executes the signed cancel in it and has the state root computed in
   advance by a native build. Only order 2 is left (read from `webData2`).
3. Both are killed. The follower restarts alone with the same root and order.
4. Negative control: with one byte of each stored `ledgers.bin` changed, the
   follower refuses to start and exits with code 4.

The log is from a version of the script that read `openOrders`. A run of the
present one is in [open-orders-reply](../RE-012-i3929-open-orders-reply/offline.log).

[container-67dd922311.log](container-67dd922311.log) repeats all steps with an
image of commit `67dd922311`, built with `--network none`. `seed.rs` had stopped
working before that: orders have a `builder` field since `0564472672`, and since
`eaa6866060` a key without an account cannot sign (`0x5b`). It now gives the
signer an account first, so its roots differ from those of the first log.

The containers have UID 10000, a read-only root file system and no
capabilities. They share the loopback interface of a container without a network.

## Repeat

```sh
git ls-files -z -- src rust-toolchain.toml | tar -cf work/context.tar --null -T -
docker build --platform linux/amd64 --network none -t hl-node115 -f src/hl-node/Dockerfile - < work/context.tar
mkdir src/hl-node/examples && cp research/work-items/RE-012-i3929-container-sync/seed.rs src/hl-node/examples/
cargo +1.95.0 run --offline --locked --manifest-path src/hl-node/Cargo.toml --example seed work/data
bash research/work-items/RE-012-i3929-container-sync/acceptance.sh hl-node115 "$PWD/work/data" USER ROOT1 ROOT2
```

`seed` prints the last three arguments. Remove `src/hl-node/examples` afterwards.

## Limits

- The state root covers this engine's own state encoding. It cannot be compared
  with a root of node #115.
- Blocks come from a trusted local peer; they have no quorum certificate.
- The image was built once for this run. Build reproducibility was not repeated.
