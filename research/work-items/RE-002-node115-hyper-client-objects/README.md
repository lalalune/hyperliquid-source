# RE-002: rebuilt hyper 0.14 client and server objects in node #115

- Component ID: vendored crates (hyper client and server, hyper-tls, h2, tokio, http, axum, matchit)
- Target: artifacts/node/115/hl-node, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Issues: #3929, #11388
- Claim status: observation (code bytes outside relocation fields); names are the names of the rebuilt instances
- Scope: 14 FDE extents, 47,177 bytes, listed in `plan.tsv` and `offline.log`. No data, linking or whole-ELF claim. No progress gate is requested.

## Reproduce

From the repository root, on x86-64 Linux with Rust 1.95.0 and the crates of `harness/probe.lock` already fetched.
Objects are compiled and compared; nothing captured or built is run.

    p=research/work-items/RE-002-node115-hyper-client-objects
    bash $p/build.sh "$w/a"
    python3 -B $p/match.py "$w/a" | diff - $p/offline.log
    python3 -B $p/register.py
    python3 -B tools/byte_window_overlaps.py

`build.sh` checks `inputs.sha256`, copies hyper 0.14.16, applies the MIT fork patch of
RE-002-i3929-p01-hyper-fork-client, and builds three small probes (`harness/*.rs`) with thin LTO, opt-level 3 and
overflow checks at several codegen-unit counts. A second set (`configs.tsv`) uses two probes made of small driver
functions: `harness/cli/roots` for the hyper client and `harness/srv/roots` for hyper 0.14.29 with axum 0.6.20.
Each row lists which drivers are compiled together and the unit count; `roots.py` writes the `main.rs`.
All drivers only call public crate APIs. `plan.tsv` names the build and exact symbol used for each extent.

## Results

For every extent the rebuilt function has the same length, all bytes outside its own relocation fields are equal,
and the unwind record is equal (`tools/unwind_compare_115.py`).
Largest: 0x2b47cc0 (16,637 B) `h2::client::Connection::poll`, 0x2a64e20 (5,380 B) and 0x159d600 (5,303 B)
`HttpConnector::call::{{closure}}`, 0x16f6f90 (3,878 B) the pinned `ConnectingTcpRemote::connect` future,
0x15aeae0 and 0x2b11c60 (3,820 B each) `ConnectingTcpRemote::connect::{{closure}}`.

The same probes also rebuilt 82 more extents (97,030 bytes), among them 0x2e77b10, 0x2a76af0 and 0x175a970.
Main registered those first, mostly in the hyper-h2-instances, hyper-partition and vendored-lock packets, so they are not listed or registered here.

The fork's "only trying" message loads the `Debug` formatter of `SocketAddr` at 0x15aec69, not the `Display`
one, so the probe uses `{:?}` there.

`offline.log` gives per extent: raw equal bytes, compared fixed bytes, relocation fields, and operands
equal / unequal / unbound. `census.json` has every operand.

- Unequal: the target of the call or data reference is not the same body as in the rebuild. Usually this is another
  inlining or another generic instance of a callee. These rows say so in the registry label.
- Unbound: imports and allocator symbols are bound by name only, or the referent is not comparable.

## Controls

- Two builds in separate directories gave identical `match.py` output.
- For each extent `match.py` also requires that one changed fixed byte, the shifted target window and one omitted
  relocation field are each rejected.
- The driver set and the unit count decide inlining, so the plan names one build for each function. The configurations
  were found by a random search over driver subsets and unit counts 1 to 32; no source or object byte was edited.
- Negative results of the same search: 0x16f7ec0 (11,346 B; best build 11,243 B) and 0x15b1340 (11,321 B; best build
  11,199 B) were not matched and are not registered.

## Limits

- The target's codegen-unit partition is not known; the counts here are search results, not recovered settings.
- Generic copies with the same bytes cannot be told apart, so type arguments in the labels are those of the rebuild.
- Dependency versions of the probe lock are not all proven for the node.

Next question: which roots and unit partition reproduce the connect_to future at 0x16f7ec0.
