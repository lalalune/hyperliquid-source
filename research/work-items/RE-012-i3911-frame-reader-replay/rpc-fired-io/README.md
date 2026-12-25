# RE-012 #3911 transport | Can a fired body timer override terminal IO?

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 37b0949525f4687ad2bc1fd2fee6973791dbb8b6. Only this packet changes.

## Evidence

rpc-driver-fire held the third socket poll Pending. Here race.py adapts
that fixture to complete a nine-byte body or return EOF or socket error
after service at ELF VA 0x5ceaa20. Initial wheel time is zero. The
fixture invokes the driver between polls, with no injected timer result.
The first poll consumes the five-byte header and 1 through 8 body bytes.
The second consumes no bytes and replaces waker 11 with 22.

At tick 20004 cancellation removes the live entry and releases 22.
At 20005 or 20006 the driver has already consumed 22. No terminal case
clones 33 or returns timeout. All 96 successful reads deliver their
bytes, including 48 marker-one completions that reach 0x477f8c0 via
the indirect call at 0x5ab57d5 and RELATIVE slot 0x64e7790 after
cancellation. Those allocate four output bytes and release the nine
input bytes. Plain success retains the original buffer. All 192 IO
failures release the nine bytes without entering the decoder.

## Reproduce from repository root

```sh
set -eo pipefail
q=research/work-items/RE-012-i3911-frame-reader-replay/rpc-fired-io
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/run.sh" | diff - "$q/run.log"
```

Two standalone optimized Rust builds agree with 288/288 interpreted
rows. See run.sh and run.log for flags, versions, FDE hashes, bytes,
branch targets and relative slots. Prefix is marker, handle tag, body
progress, tick delta, event (d data, e EOF, x error). Driver events
follow rpc-driver-fire. R gives state, read capacity, charge, payload
hex or error, allocation sizes, free sizes and full wheel restoration.
The equality and wake-slot mutations change ownership events. Flipping
the final literal changes decoded 74657374 to 74657375.

Single-thread interpreter with the same XADD, scripted clock, socket,
handle, allocation and vtable boundaries as rpc-driver-fire. No captured
execution, scheduler inference, compiled identity, masks, registry or
gate claim. Next check partial third reads followed by Pending after
firing, including accounting for bytes consumed before timeout.
