RE-012-i3919-node-runtime-private-ip-table
==========================================

Status: node 115 FDE 0x5b09ce0 (175 B) is relocation-qualified against a rebuilt body: 167 / 167 bytes
equal outside 2 relocation operands, two builds agree. It is the initialiser of a
LazyLock<Vec<(Ipv4Addr, Ipv4Addr)>> static: it allocates 64 bytes, stores eight (private, public)
IPv4 address pairs and returns the Vec. One new window, component node-runtime (first-party data,
generic LazyLock code). Partial: it does not close a component gate. Found while working the exchange
part list (3919), so the issue number is 3919; the owner is node-runtime.

Target: Linux x86-64 hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (verify.py output in offline.log)
----------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | References | Window |
| --- | ---: | ---: | ---: | --- | --- |
| 0x5b09ce0 | 175 | 167 / 167 | 2 | no direct caller; one R_X86_64_RELATIVE slot 0x64fdf90 | node115-i3919-node-runtime-private-ip-table-5b09ce0 (new) |

- The two relocation operands are GOT calls: _rjem_malloc (slot 0x64df480) and
  alloc::alloc::handle_alloc_error (slot 0x64df490). verify.py checks each operand's linked slot and
  its value in the target; these are link-time destinations, not bytes copied into the rebuild.
- Byte controls: flipping any one of the 175 linked bytes is rejected (167 as instruction mismatch, 8 as
  linked operand); renaming either source symbol is rejected.
- The only reference to 0x5b09ce0 is the RELATIVE slot 0x64fdf90 (the stored init function pointer);
  verify.py checks that no other relocation points at it and that it has no direct call or jump.
- The eight pairs, as stored by #115: 172.31.8.148 -> 43.206.47.239, 172.31.8.11 -> 3.115.82.128,
  172.31.0.143 -> 54.250.198.159, 172.31.5.30 -> 54.64.115.135, 172.31.3.250 -> 18.177.47.248,
  172.31.1.142 -> 18.182.46.12, 172.31.14.167 -> 43.206.157.116, 172.31.12.35 -> 43.207.136.220.

Inferences
----------

- The Vec pointer and length (0x64fdf98, 0x64fdfa0; Once word 0x64fdfa8) are read by 0x4d566f0 and
  0x4d56a00, which the owner table (RE-001-node115-function-owners) assigns to node-runtime; hence the
  component. The pairs look like a private-to-public address map of known peers.
- The probe's static name PRIVATE_TO_PUBLIC and the lookup function zz are invented; the lookup only
  gives the static a user so the initialiser is emitted.

Unknowns
--------

- The real static name and the code that consumes the table (0x4d566f0, 0x4d56a00 are not rebuilt).

Reproduce
---------

    python3 research/work-items/RE-012-i3919-node-runtime-private-ip-table/verify.py

Build: rustc 1.95.0, ThinLTO, opt-level 3, codegen-units 16, cdylib, allocator stand-in that forwards
to the prefixed jemalloc symbols like tikv-jemallocator (symbols left unresolved; nothing is executed).
