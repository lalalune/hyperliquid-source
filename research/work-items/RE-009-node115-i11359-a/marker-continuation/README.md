# RE-009 #11359 · Continuing an ABCI restart map across an ignored value

Storage / abci / serialization, Linux x86-64 #115 artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e745ac660d01cc2da189cd80dfe9021c720c34d4. Static ELF VAs.

## Evidence

Earlier ignored-* packets tested individual values. map-presence injected
a skip result. Here a single borrowed reader spans the map and a suffix.
At 0x1b451e7 the outer reader passes R14 as RSI. The helper reads the
marker class and payload at +32/+33 and writes 1 to +32 before testing
the previous class. Only 1 consumes a fresh wire byte. Cached fixstr
0xa0 goes to 0x19ccdc9 to reload remaining length before joining the
fresh path. Cached integer classes 0 and e0 use the saved payload at
0x19ccb88. Reserved c1 terminates with tag 2.

Tag 9 returns through 0x1b4520c to increment the pair count. Equality
at 0x1b45122 stops before taking another marker. Otherwise 0x1b45128
takes the same reader's cache, again clearing it before dispatch.
The sibling map-integer-keys establishes the five unsigned zero aliases
that enter 0x1b454ee and reach 0x199ce60 if absent. The local loader
starts empty. The cached path is conditional, with no claim the loader
prefetches these values.

## Reproduce

From root with make fde-index populated, Python 3.12.3, Capstone 5.0.7,
GNU nm/readelf 2.42 and rustc/Cargo 1.95.0. run.sh uses the sibling
ignored-scalars Cargo.lock offline and rustc --edition 2021 -O.
Only map.rs and its public dependencies run.

~~~sh
p=research/work-items/RE-009-node115-i11359-a/marker-continuation
for suffix in a b; do
  bash "$p/run.sh" "$suffix" >work/continuation.log
  cmp "$p/offline.log" work/continuation.log
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

## Implementation and comparison

The independent map visitor uses a u8 child in place of Exchange.
It runs directly and through Option to prime non-null markers using
rmp-serde 1.3.0 deserialize_option. Nil is consumed by Option itself.
The next u8 witnesses continuation. Expectations use the above branches
and sibling scalar, blob, extension and container findings. All 256 wire
markers follow key 1. Controls change pair count and second key, cut
before key or child, or supply c1. An initial incorrect array16 fixture
8201dc0158002a07 returned EOF in both modes because 0158 declares 344
children. The generator now writes full 16/32-bit counts.

Two builds gave identical offline.log including case hashes, FDE hashes,
instruction bytes and three raw dispatch tables. All 2300 maps passed
both modes. The recursive compiled any_inner has 1621 bytes versus 1553
in the target. No aligned code comparison or masks. For each signed
table entry we compare the first index sharing that destination, checking
all land on decoded instructions in the corresponding FDE. All 225 agree
across 0x5064dc, 0x578718 and the compiled reader (17 groups, including
unused discriminants). Redirecting c1 to nil fails. This measures grouping
only and cannot detect a permutation of distinct arms.

## Limits

No new window or gate. The existing node115-rmp-anyinner-19ccaf0 covers
the dependency. No captured execution, actual Exchange, certificates or
recorded-root replay. Next test byte and text identifiers after the skip.
