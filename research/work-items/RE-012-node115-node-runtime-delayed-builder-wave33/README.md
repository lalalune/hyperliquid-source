# RE-012: delayed channel builders of node #115 (0x2e06e40, 0x2e06ac0), independent reproduction

- Component: node-runtime, issue #3927. Target: Linux x86-64 node #115,
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis and compilation only.
- Status: **not registered**. RE-012-node115-agy-runtime-batch3 (commit 4ad2f8641f) registered both extents
  from its own compiled rebuild while this packet was being built; see withdrawn.json. This packet is a second,
  independent reproduction from a different model and adds no windows.

## Result (offline.log)

model/ is the probe of RE-012-node115-channel-forwarder-workers with the builder rewritten. A fresh build
(node crate at 4 codegen units) gives two 882-byte instances of node::channel::delayed that equal #115 outside
their relocation fields, with equal LSDA call-site tables:

| #115 VA | Bytes | Relocation bytes | Other differences | Item |
| --- | ---: | ---: | ---: | --- |
| 0x2e06e40 | 882 | 80 | 0 | two-pointer enum (Pair), worker future 0x118 B |
| 0x2e06ac0 | 882 | 80 | 0 | one Arc, worker future 0x108 B |

1,604 single-byte changes outside the relocation fields are each rejected. All 18 destinations per function pair
one to one with model symbols (net_utils::channel::channel twice, the worker future drop, Sender/Receiver drops,
base::spawn_named through the GOT, format_inner, jemalloc). The survey equals at node-crate units 4, 5, 6 and
differs at 1, 2, 3, 8 and 16 (model sizes in offline.log).

## What the source must say

Observed in the target, reproduced by the model:

- label is a runtime &str argument (both callers pass constants, from far-away units, so no constant propagation)
  and the function keeps external linkage (it returns the sret pointer in rax).
- The task name is a temporary in the spawn call: named.then(|| format!("{label}_forwarder")).as_deref() is
  evaluated before the output-sender clone and dropped right after spawn.
- The worker captures a clone of the output sender, made inside the boxed argument; the original is returned.
- The return value is ((input sender, output sender), output receiver): a flat triple writes the sret slot
  directly and misses the 0x50-byte copy (879 B).

Negative steps on the way (sizes from the same model): label constant-folded 817 B; let-bound name and clone
before the call 802 B; flat triple 783/879 B.

Item types, the spawn wrapper and the fillers are stand-ins; only the builder bodies are claimed.

## Reproduce

    python3 -B verify.py --check                  # re-derive records.json from bodies.bin
    python3 -B verify.py --build DIR --check      # fresh cargo build (vendored crates, --offline)
    python3 -B verify.py --build DIR --survey
