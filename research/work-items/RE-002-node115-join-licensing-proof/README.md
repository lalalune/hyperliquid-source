# RE-002 #3929 · Private HTTP and TLS connector ownership on #115

Linux x86-64 artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `1ea8993f74015a72e62f4db038bac89fd5754044`. Static offline evidence only.

The [fork audit](../RE-002-i3929-zforks-closure-and-license-audit/README.md)
left three hyper-tls-fork Location FDEs unmatched (7,108 bytes).
The [patch analysis](../RE-002-node115-private-forks-patch-analysis/README.md)
inferred the Hyper dependency from source coordinates. Here each of those
three bodies has a specific inner connector binding and a versioned native
backend. These are transport ownership candidates for the coordinator.

## Observations

All addresses below are hex ELF VAs. The two vtable columns give bases.
Both method pointers are R_X86_64_RELATIVE addends at base + 0x18.

| Constructor | Outer table | TLS poll | Inner table | Indirect call | HTTP poll |
|---|---|---|---|---|---|
|15d0660|6400f80|15d09e0|63ff730|15d0a34|159d600|
|16d7df0|640a620|16d82c0|640e908|16d8314|17457f0|
|294f1a0|6440d68|294f520|6446298|294f574|2a64e20|

After SSL_CTX_up_ref each successful constructor sequence stores the inner
table at copy source +0x30 and zero at +0x39. memcpy copies 296 bytes.
RAX returns the destination and RDX the outer table (size 296, alignment 8).
The outer entry dispatches on the byte at +0x39. State zero loads +0x30
into RAX, saves it at +0x48 and calls [RAX+0x18]. The inner tables describe
3744 bytes aligned to 8. All three inner bodies reference hyper-fork
connect/dns.rs:121:24 and connect/http.rs:280:27.

All outer bodies reference hyper-tls-fork/client.rs (src/client.rs:127:19)
and tokio-native-tls src/lib.rs:310:5. Their SSL_new paths converge at
5bab6c0. Three distinct SSL_connect callers reference vendored openssl
src/ssl/mod.rs:4054:48. Each outer body also reaches SSL_do_handshake and
BIO_new through the static edges in [offline.log](offline.log). The ELF
requests OPENSSL_3.0.0 for the four SSL symbols from libssl.so.3 and for
BIO_new from libcrypto.so.3. This binds actual import users beyond the
[system library inventory](../RE-002-i3929-rr03-public-deps-and-syslibs-audit/README.md).

## Interpretation and limits

The vtable roles, future polling and ownership names are inferred from
the paired layout, dispatch and Locations. A replacement for these TLS
paths must account for the private HTTP connector and OpenSSL integration.
Upstream license candidates in the audit confer no demonstrated rights to
private changes. Exact crate revisions, patches, loaded library builds and
runtime path feasibility remain open. No source match, byte credit or gate
change is claimed.

The verifier decodes 31 complete FDE ranges from .eh_frame via .eh_frame_hdr.
CFG traversal allows both branch outcomes and returning calls, using selected
5/4/5 relative switch entries per TLS body. No exhaustive state or exception
analysis. Inner HTTP Locations are linear instruction xrefs within their FDEs.
The method binding assumes the constructed object is passed intact. Dynamic
symbol versions are joined through relocation, dynsym, versym and verneed.
No normalization or captured execution.

## Evidence

From the repository root on Linux AMD64 with Capstone 5.0.7 and pyelftools 0.32
run the following commands.

```sh
p=research/work-items/RE-002-node115-join-licensing-proof
python3 "$p/verify.py" >work/join-replay.log
cmp "$p/offline.log" work/join-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The real input is authenticated before parsing. Two independent in-memory
corruptions redirect the first outer or inner method relocation to the
second family's valid entry. Each must fail its own binding check with
the digest guard bypassed for the mutated copy. Base make doctor and
make verify passed. Full integration testing remains with the reviewer.
