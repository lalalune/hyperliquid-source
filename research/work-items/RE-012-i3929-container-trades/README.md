# RE-012: trades, funding and account state in `hl-node` containers

- Component: `src/hl-node` image; issue #3929 (RR-07, RR-09, RR-10).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source: the commit in the first line of [container.log](container.log).
- Status: delivery check of existing reconstructions. This packet has no new
  target observation and requests no gate. The captured node was not run.

## Question

[`RE-012-i3929-container-sync`](../RE-012-i3929-container-sync/README.md) fetched a cancel. Since then
blocks can trade and pay funding, and `/info` answers `clearinghouseState`. Does the image
do all of that, and does its HEALTHCHECK work?

## Result

[container.log](container.log), from [acceptance.sh](acceptance.sh):

1. The follower restores the checkpoint of block 1, with an offer of another account.
2. The seed starts. The follower fetches three blocks. In the first the user buys 20 units,
   the second samples the book, and the third starts an hour and pays funding. The follower has the state root
   that a native build computed, and answers `clearinghouseState` with the same text.
3. Both are killed. The follower restarts alone with the same root and the same answer.
4. Docker reports the seed as healthy. The probe of the image passes while a server is on port 3001
   and fails after it is killed.
5. Negative control: with one byte of each stored `ledgers.bin` changed, the follower refuses to start
   and exits with code 4.

The mark price is 0.99 and the oracle price 0.97. The samples had 0.98 bid and 1 asked, so the
premium is 0.02 / 0.97. Less 0.0005 and divided by 8, on 19.40 USD, that is the 0.048787 USD that the
user paid.

The containers have UID 10000, a read-only root file system and no capabilities. They share the loopback
interface of a container without a network.

## Repeat

```sh
git ls-files -z -- src rust-toolchain.toml LICENSE | tar -cf work/context.tar --null -T -
docker build --platform linux/amd64 --network none -t hl-node115 -f src/hl-node/Dockerfile - < work/context.tar
mkdir src/hl-node/examples && cp research/work-items/RE-012-i3929-container-trades/seed.rs src/hl-node/examples/
cargo +1.95.0 run --offline --locked --manifest-path src/hl-node/Cargo.toml --example seed work/data
bash research/work-items/RE-012-i3929-container-trades/acceptance.sh hl-node115 "$PWD/work/data"
```

Remove `src/hl-node/examples` afterwards. The build needs the two base images in the local store.

## Limits

- The native build has the same source, so equal answers show that the image and the restart keep
  them, not that they are those of #115. The packets of each feature have that evidence.
- The state root covers this engine's own state encoding. It cannot be compared with a root of
  node #115.
- Market, terms and balances are put into the first checkpoint by `seed.rs`. No action can set
  them yet.
- Blocks come from a trusted local peer; they have no quorum certificate.
- The probe always asks port 3001. A node with another `--http-bind` port is reported as unhealthy.
- The image was built once for this run. Build reproducibility was not repeated.

## Evidence

Change types: non-ui

Proof of change: the result above.

Runtime logs: [container.log](container.log).
