# RE-012 #11361 · Exchange map rows to userRateLimit HTTP body

Linux x86-64 #115, fees, hl-node and info-api, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference `0cf4c77224370c9c3f7a0dc5cedc09a475d30ee0`.
Static differential observation on synthetic rows.

## Reproduce

From repository root, Python 3.12.3, Capstone 5.0.7, Rust 1.95.0,
with the locked info-api dependencies available offline

```sh
p=research/work-items/RE-012-i11361-user-rate-limit-fields/rows-http
python3 -B "$p/http_rows.py" | diff -u "$p/http.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: 54 volume arrangements times three independent usage
conditions. Each projection must reach the pair fold and spot once,
the perp reader twice per venue, then produce a checked tag 24.
The selector must return 200 and application/json. All 162 bodies match
Rust exactly, including field order and decimal text.

Proof of change: [ready-json](../ready-json) supplied both volume
results. [volume-rows](../volume-rows) stopped before the ready handler.
Here ELF VA 0x2976385 through 0x2975c1f exclusive reads actual row
bytes via 0x2a8b0a0, 0x4716be0 and 0x4716cc0. In fixture 3, spot 19
and perp 79 plus 3 cross the 100 boundary. Losing the spot row leaves
0.82 and losing the matching perp leaves 0.19. Both lower the cap by
one. A usage miss preserves volume and cap while clearing both counters.

Runtime logs: [http.log](http.log) records fixture tuples in volume-rows
order, charged and reserved inputs, usage hit flag, ready payload,
projection and writer steps, target HTTP fields and JSON. It includes
a mixed path in order, visited bytes inside the listed ELF VA FDEs,
slot bindings and four source-load corruptions with their changed bodies.

## Implementation and comparison

[http_rows.py](http_rows.py) runs the existing Rust fold_extended probe
and feeds its total and the usage inputs to the offline locked info-api
build and unchanged hl-node user_rate_limit module via the ready-json
driver. The local projection adapts the path bound and expected callbacks
to interpreted lookups. No captured executable runs. No output masks.

## Results and limitations

The tag and 32 payload bytes cross into a fresh selector memory image.
Clock, allocation, release, defaults and returning diagnostics remain
modeled. No multi-entry map, real synchronization, Rust HTTP transport,
helper identity or registry credit. Engine::user_rate_limit_json still
supplies Main volume and zero reserve. Next check the multi-entry map
selection and its effect on the two venue reads. No gate requested.
