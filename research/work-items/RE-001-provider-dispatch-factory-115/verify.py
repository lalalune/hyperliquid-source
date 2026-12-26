#!/usr/bin/env python3
"""Self-checks for this packet.

Run from the repo root:
    python3 research/work-items/RE-001-provider-dispatch-factory-115/verify.py

Checks: artifact digest, manifest, excerpt regeneration (byte-identical to
fresh objdump), FDE identities, raw-binary spot bytes, literals, lea
census, semantic-only records, and the model tests. Exits non-zero on any
failure.
"""
import hashlib
import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BIN = ROOT / "artifacts" / "node" / "115" / "hl-node"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

CHECKS = []


EXPECTED_FRAMES_EXACT = ['function\tfde_start\tfde_end', '0x5ffabd0\t0x5ffabd0\t0x5ffae04', '0x5ffa710\t0x5ffa710\t0x5ffaad9', '0x5ffae10\t0x5ffae10\t0x5ffaea1', '0x5ffba10\t0x5ffba10\t0x5ffbdd9', '0x5ffbde0\t0x5ffbde0\t0x5ffbe71', '0x5ff9fe0\t0x5ff9fe0\t0x5ffa674', '0x60bb890\t0x60bb890\t0x60bb932', '0x5ff0300\t0x5ff0300\t0x5ff03e3', '0x609e510\t0x609e510\t0x609f073', '0x6099ce0\t0x6099ce0\t0x6099e34', '0x5d350c0\t0x5d350c0\t0x5d35145', '0x61cf670\t0x61cf670\t0x61cf767', '0x5fefe90\t0x5fefe90\t0x5fefef9', '0x609e2d0\t0x609e2d0\t0x609e3e2']


def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'task': 'RE-001', 'work_item': 'RE-001-provider-dispatch-factory-115', 'question': "What does the small host 0x5ffabd0 do -- the 2-site RegisterOptions host from #4372's census and the non-'ROT13' dispatch path left open by #4395 -- and how does its delegate 0x5ffa710 resolve a provider name? Resolves the open unknowns left by #4395 (the 0x5ffabd0 dispatch) and #4372 (census site 0x5ffacee).", 'artifact': 'work/hl-node-115.bin', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'resolves': {'pr': 4395, 'open_unknown': "The small host 0x5ffabd0's full dispatch (the non-'ROT13' path via 0x60bb890 / 0x5ffa710) -- not pinned in #4395; also #4372's census site 0x5ffacee (RegisterOptions in FDE 0x5ffabd0..0x5ffae04).", 'answer': "The host 0x5ffabd0 is slot 21 of the CTREncryptionProvider vtable 0x64cffb0: a dispatch factory (Status* out, holder, name, block_size). If the holder's cipher slot (+0x20) is already occupied it returns kNotSupported 'Cannot add keys to CTREncryptionProvider' (40 bytes, literal 0x968090). If name == 'ROT13' (literal 0x4487d6) it builds a 0x28-byte ROT13BlockCipher in place (vtable 0x64cfea0, block_size from r8 at +0x20), registers group 'ROT13BlockCipherOptions' with the block_size map 0x65052c0, wraps the cipher in a 0x18-byte non-inplace shared_ptr control block (vtable 0x64d0128, counts (1,1) from 0x459b20) and stores it into the holder, releasing the old cipher. Otherwise it copies the name into a stack string, default-inits a ConfigOptions with 0x60bb890, and delegates to the registry dispatcher 0x5ffa710, which pthread_once-inits the provider registry map 0x6505278, configures the provider through the options-map host 0x609e510, and either resets the cipher slot or dispatches to the registry factory 0x5ff9fe0."}, 'factory_0x5ffabd0': {'address': '0x5ffabd0', 'fde': '0x5ffabd0..0x5ffae04', 'vtable': '0x64cffb0', 'vtable_slot': 21, 'vtable_typeinfo': 'N7rocksdb21CTREncryptionProviderE', 'signature': '(Status* out, holder, name char*, block_size)', 'gate': {'site': '0x5ffabf9', 'test': 'holder+0x20 (cipher shared_ptr object) == 0', 'occupied_outcome': {'status': 'kNotSupported (code 3)', 'message': 'Cannot add keys to CTREncryptionProvider', 'message_literal': '0x968090', 'message_bytes': 40, 'location': 'empty string 0x4376fd', 'status_ctor_site': '0x5ffac3b'}}, 'rot13_path': {'name_test': "strcmp(name, 'ROT13' @ 0x4487d6) == 0 at 0x5ffac83", 'steps': ['operator new 0x28 bytes for the cipher (call 0x5ffac95)', "build the group name 'ROT13BlockCipherOptions' from literal 0x443890 with 0x5ff0300 at 0x5ffacd9", 'store vtable 0x64cfea0 at +0x00 (lea 0x5ffacc1); zero +0x08/+0x10/+0x18 (the Configurable group-vector triple)', 'store the block_size argument (r8) at +0x20 (0x5ffacc8)', 'call RegisterOptions 0x6099ce0 at 0x5ffacee with (cipher, name, options base cipher+0x20, map 0x65052c0)', 'operator new 0x18 bytes for the shared_ptr control block (call 0x5ffad15)', 'load the (1,1) counts from qword 0x459b20 (0x5ffad1a); store the control-block vtable 0x64d0128 at +0x00 (lea 0x5ffad31), the counts at +0x08, the cipher at +0x10', 'store the cipher at holder+0x20 and the control block at holder+0x28; release the old control block via 0x5d350c0 (call 0x5ffad44) when non-null', 'write a 16-byte zero Status (kOk) into *out and return rdi (0x5ffad4b)'], 'object': {'size_bytes': 40, 'vtable': '0x64cfea0', 'typeinfo': '*N7rocksdb12_GLOBAL__N_116ROT13BlockCipherE', 'typeinfo_object': '0x64cf770'}, 'control_block': {'size_bytes': 24, 'vtable': '0x64d0128', 'typeinfo': '*St15_Sp_counted_ptrIPN7rocksdb12_GLOBAL__N_116ROT13BlockCipherELN9__gnu_cxx12_Lock_policyE2EE', 'typeinfo_object': '0x64cf820', 'use_weak_counts': '(1, 1)', 'counts_source': 'qword 0x459b20 = 0x100000001', 'note': 'Non-inplace: the cipher (0x28) and its control block (0x18) are separate allocations, unlike the 0x38-byte inplace blocks built by the 0x5ff6a00 / 0x5ff6d60 factories in #4395.'}}, 'delegate_path': {'condition': "strcmp(name, 'ROT13') != 0", 'steps': ['copy the name into the stack string at 0x20(%rsp) with 0x5ff0300 at 0x5ffad7c', 'default-init the ConfigOptions at 0x40(%rsp) with 0x60bb890 at 0x5ffad84', 'call the registry dispatcher 0x5ffa710 at 0x5ffad95 with (out, opts=0x40(%rsp), name=0x20(%rsp), cipher-slot=&holder+0x20)', "release the ConfigOptions' shared_ptr field at 0x88(%rsp) via 0x5d350c0 (call 0x5ffad9a) when non-null; dispose the stack strings; return"]}, 'e8_callers': [], 'lea_references': [], 'reach_note': 'No direct E8 caller and no lea site binary-wide: the factory is reached only through CTREncryptionProvider vtable slot 21 (rela addend 0x5ffabd0 at 0x64d0058).'}, 'dispatcher_0x5ffa710': {'address': '0x5ffa710', 'fde': '0x5ffa710..0x5ffaad9', 'signature': '(Status* out, ConfigOptions* opts, name string, cipher-slot*)', 'twin': '0x5ffba10 (byte-identical modulo RIP-relative operands)', 'steps': ['pthread_once-init the provider registry map 0x6505278 with init routine 0x5ff9c50 (call 0x5ffa790; GOT guards 0x64ed818/0x64ed820/0x64ed828)', 'build a 56-byte stack option map at 0x50(%rsp) (bucket count 1, load factor 1.0f) and an empty out_name string at 0x90(%rsp)', 'call the options-map host 0x609e510 at 0x5ffa85a with (Status@0x20(%rsp), opts, object=*cipher-slot, name, out_name, map)', 'on a non-kOk Status: move-assign it into *out with 0x5fefe90 (call 0x5ffa886), clean up, return', 'on kOk with a non-empty out_name: call the registry factory dispatch 0x5ff9fe0 at 0x5ffa962 with (Status@0x40(%rsp), ConfigOptions+0x40, out_name, cipher-slot); the returned Status is moved to the stack temp at 0x30(%rsp), then: if ConfigOptions byte +0x01 != 0 and the code is 3, the temp is zeroed (0x5ffaa70) and *out = kOk (the error is swallowed); if +0x01 == 0 and the code is 0, the null-checked configure entry 0x609e2d0 runs at 0x5ffaa45 and its result becomes *out; otherwise the factory Status becomes *out', "on kOk with an empty out_name and a non-empty map: kNotSupported 'Cannot reset object ' (20 chars, literal 0x433f9f) via the Status ctor at 0x5ffaa27", 'on kOk with an empty out_name and an empty map: zero the cipher shared_ptr slot, release the old cipher via 0x5d350c0 (call 0x5ffa918) when non-null, *out = kOk'], 'e8_callers': ['0x5ffad95', '0x5ffae40'], 'note': 'The factory-dispatch tail is pinned at branch level (the +0x01 gate, the code-3 swallow, the code-0 0x609e2d0 fallback); the C++ meaning of ConfigOptions byte +0x01 and the per-move order of the Status temps are open unknowns.'}, 'wrapper_0x5ffae10': {'address': '0x5ffae10', 'fde': '0x5ffae10..0x5ffaea1', 'signature': '(Status* out, ?, ?, record rcx, record r8, shared_ptr-slot r9)', 'twin': '0x5ffbde0 (byte-identical modulo RIP-relative operands)', 'steps': ["if rcx+0x08 == 2 and the string at (%rcx) starts with 'id' (immediate 0x6469 at 0x5ffae63) and r8+0x08 == 0: zero the shared_ptr at (%r9), releasing the old cipher via 0x5d350c0 (call 0x5ffae81) when non-null, *out = kOk, return", 'otherwise forward (out, rdx, r8, (%r9)) to the dispatcher 0x5ffa710 (call 0x5ffae40)'], 'e8_callers': [], 'address_taken': 'GOT slot 0x64ed9b0 (RELATIVE reloc, addend 0x5ffae10)', 'note': 'No direct E8 caller: the address is taken in a GOT slot, so the wrapper is reached through a function-pointer table; no RIP-relative lea/mov-load of that GOT slot exists in .text, so the table is reached by indexed access -- the exact indexing is an open unknown.'}, 'registry_factory_dispatch_0x5ff9fe0': {'address': '0x5ff9fe0', 'fde': '0x5ff9fe0..0x5ffa674', 'role': "Cited callee of the dispatcher: looks the resolved name up in the provider registry (lookup helper 0x5ff9c60, called at 0x5ffa023) and invokes the matched factory through an indirect call; error paths build Status messages from literals 0x4487c0 ('Cannot make a shared '), 0x43fa43 ('BlockCipher'), 0x432138 (' from unguarded one '), 0x439466 ('Could not load ').", 'e8_callers': ['0x5ffa962'], 'note': 'Internals (lookup key, factory-table layout) are open.'}, 'config_init_0x60bb890': {'address': '0x60bb890', 'fde': '0x60bb890..0x60bb932', 'role': 'ConfigOptions default initializer (cited callee)', 'steps': ["write 0x01010100 at +0x00, +0x08 = &+0x18, byte +0x04 = 0, +0x10 = 1, ';' (0x3b) at +0x18, +0x28 = 0, byte +0x2c = 0xff, +0x30 = 0x80000", 'call 0x5fe2860 twice, storing each result at +0x38; call 0x61f9400 on +0x40'], 'e8_callers': ['0x5d8eacf', '0x5e3406f', '0x5e34458', '0x5ffad84', '0x60a1dcf', '0x60a20cd', '0x60d4a48', '0x612073b', '0x61c83aa'], 'note': 'A shared helper (9 call sites binary-wide); the field identities of +0x08/+0x38/+0x40 are open.'}, 'string_ctor_0x5ff0300': {'address': '0x5ff0300', 'fde': '0x5ff0300..0x5ff03e3', 'role': 'std::string ctor from a C string (cited callee)', 'steps': ['strlen the source; SSO (<=15 bytes) copies inline with a NUL terminator; longer strings heap-allocate via _M_create'], 'e8_callers': ['0x5ff113b', '0x5ff6e3c', '0x5ff7362', '0x5ff7dbf', '0x5ff7e6a', '0x5ff810b', '0x5ff8918', '0x5ff8ae3', '0x5ff8b84', '0x5ff912e', '0x5ff92f0', '0x5ff937c', '0x5ffa1d4', '0x5ffa32a', '0x5ffa411', '0x5ffacd9', '0x5ffad7c', '0x5ffb4d4', '0x5ffb63a', '0x5ffb719']}, 'maps': {'0x65052c0': {'group': 'ROT13BlockCipherOptions', 'entries': [{'key': 'block_size', 'key_literal': '0x43a5f7', 'insert_site': '0x5ff7fc4', 'atexit_site': '0x5ff8016', 'pack_record+0xa8': '0x100000016', 'type': 22, 'verification': 1, 'flags_record+0xb0': '0x400', 'offset_record+0x00': 0}], 'initializer': '0x5ff7c90 (pinned by #4389)', 'note': 'The dispatch factory registers against the same map as the 0x5ff6a00 / 0x5ff6d60 / 0x5ff7120 factories.'}, '0x6505278': {'role': 'provider registry map', 'initializer': '0x5ff9c50 via pthread_once', 'lea_references': ['0x5ffa786', '0x5ffba86'], 'entries': "The (factory, paired-function) pairs of #4395 ('1://test' -> 0x5ff6a00, 'CTR' -> 0x5ff6d60, 'ROT13' -> 0x5ff7120); the full entry list is built by the initializer and is open."}}, 'vtables': {'0x64cffb0': {'typeinfo': 'N7rocksdb21CTREncryptionProviderE', 'typeinfo_object': '0x64cf740', 'slots': 27, 'pinned_slots': {'0': 'complete dtor 0x5ff2f00', '1': 'deleting dtor 0x5ff30b0 (#4395)', '9': 'ConfigureOptions entry 0x609d0e0 (#4334)', '10': 'ConfigureOption core 0x60986b0 (#4328)', '12': 'slot-12 serializer 0x609de80 (#4328)', '13': 'GetOptionName 0x609d980 (#4334)', '15': 'GetId 0x5d32a30 (#4328)', '16': 'name-match predicate override 0x5ff1030 (base 0x5d2e770, #4349)', '17': 'Inner 0x5d2ca00 (#4349)', '18': 'NickName() 0x5d2ca10 (#4349)', '21': 'dispatch factory 0x5ffabd0 (pinned here)'}, 'open_slots': '19 (0x5fefa30), 20 (0x5ff5140), 22 (0x5ff3890), 23 (0x5ff02e0), 24 (0x5fefa40), 25 (0x5ff49b0)'}, '0x64d0128': {'typeinfo': '*St15_Sp_counted_ptrIPN7rocksdb12_GLOBAL__N_116ROT13BlockCipherELN9__gnu_cxx12_Lock_policyE2EE', 'typeinfo_object': '0x64cf820', 'slots': 6, 'slot_targets': ['0x5fefb60', '0x5fefd10', '0x5ff0580', '0x5fefd20', '0x5fefc60', '0x0']}}, 'cited_context': {'0x609e510': 'options-map host (pinned by #4349); called at 0x5ffa85a and 0x5ffbb5a', '0x6099ce0': "RegisterOptions helper (pinned by #4372); the dispatch factory's site is 0x5ffacee", '0x609e2d0': 'null-checked configure entry (pinned by #4334); called at 0x5ffaa45 and 0x5ffbd45', '0x5d350c0': 'shared_ptr control-block release (pinned by #4395); 7 sites in this packet', '0x61cf670': 'Status ctor (code, location, message); 7 sites in this packet', '0x5fefe90': "Status move-assign; the dispatcher's error path", '0x5ff7120': "ROT13 ':'-split factory (pinned by #4389); the registered 'ROT13' entry", '0x5ff6a00': '1://test factory (pinned by #4395)', '0x5ff6d60': 'CTR factory (pinned by #4395)'}, 'open_unknowns': ['The C++ name of the slot-21 virtual (0x5ffabd0): its behavior is an add-cipher entry (gate + ROT13 build + registry delegate), but the source name is open.', "The exact C++ type of the factory's holder argument and of the out slot -- open.", "The registry factory dispatch 0x5ff9fe0's internals: the lookup key, the factory-table layout, and the per-branch Status outcomes -- open.", 'The C++ meaning of ConfigOptions byte +0x01 (the gate that chooses the code-3 swallow vs the code-0 0x609e2d0 fallback in the dispatcher tail) -- open; the branch structure itself is pinned.', "The wrapper 0x5ffae10's record arguments (rcx/r8): which option records they are, and why the 'id' + count-2 + empty-r8 case clears the cipher instead of dispatching -- open.", 'Why two byte-identical dispatcher/wrapper pairs exist (0x5ffa710/0x5ffae10 vs 0x5ffba10/0x5ffbde0): distinct instantiations or duplicate emission -- open.', 'The ConfigOptions field identities at +0x08/+0x38/+0x40 (0x60bb890) and +0x48 (released in the delegate cleanup) -- open.', 'The CTR vtable slots 19/20/22/23/24/25 and the control-block vtable slots 0..4 (0x5fefb60/0x5fefd10/0x5ff0580/0x5fefd20/0x5fefc60) -- C++ names open.', "The slot-16 override 0x5ff1030's body (the CTR provider's name-match predicate) -- not pinned here.", "The remaining RegisterOptions clusters from #4372's census (2-site hosts 0x6029390 / 0x6086e00 / 0x6202a10 / 0x6205790) -- still unanalysed."]}


def records_exact_mismatch(records):
    return None if records == EXPECTED_RECORDS_EXACT else 'records.json'


def check(name, ok, detail=""):
    CHECKS.append((name, bool(ok), detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")
    return bool(ok)


def sections(data: bytes):
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, _ = struct.unpack_from("<HHH", data, 0x3A)
    out = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        _, _, _, addr, offset, size, _, _, _, _ = struct.unpack_from(
            "<IIQQQQIIQQ", data, off)
        out.append((addr, offset, size))
    return out


def read_va(data: bytes, secs, va: int, n: int) -> bytes:
    for addr, offset, size in secs:
        if addr <= va < addr + size:
            return data[offset + va - addr: offset + va - addr + n]
    raise ValueError(f"no section contains {va:#x}")


def main() -> int:
    sys.path.insert(0, str(ROOT / "tools"))
    from fde_extents import eh_frame_records
    from provider_dispatch_factory_115 import dispatch  # noqa: F401

    data = BIN.read_bytes()
    secs = sections(data)
    ok = True
    ok &= check('frames.txt exact', frames_exact_mismatch((HERE / 'frames.txt').read_text().splitlines()) is None)
    ok &= check('records.json exact', records_exact_mismatch(json.loads((HERE / 'records.json').read_text())) is None)

    ok &= check("artifact digest",
                hashlib.sha256(data).hexdigest() == DIGEST, DIGEST[:16])

    manifest = (HERE / "MANIFEST.sha256").read_text().splitlines()
    seen = set()
    for line in manifest:
        digest, _, name = line.partition("  ")
        path = HERE / name
        seen.add(name)
        ok &= check(f"manifest {name}",
                    path.is_file()
                    and hashlib.sha256(path.read_bytes()).hexdigest() == digest,
                    digest[:12])
    packet_files = sorted(
        p.name for p in HERE.iterdir()
        if p.is_file() and p.name != "MANIFEST.sha256")
    ok &= check("manifest covers all packet files",
                seen == set(packet_files),
                f"{len(seen)} listed, {len(packet_files)} present")

    # Excerpts byte-identical to fresh objdump (repo-relative path).
    import export_excerpts
    for name, (start, end) in export_excerpts.FUNCTIONS.items():
        fresh = subprocess.run(
            ["objdump", "-d", f"--start-address={start:#x}",
             f"--stop-address={end:#x}", "artifacts/node/115/hl-node"],
            cwd=ROOT, capture_output=True, text=True, check=True).stdout.replace("artifacts/node/115/hl-node", "work/hl-node-115.bin")
        stored = (HERE / f"fn-{name}.objdump.txt").read_text()
        ok &= check(f"excerpt fn-{name}", fresh == stored)

    # FDEs.
    _, frames = eh_frame_records(data)
    fdes = {(f["start"], f["end"]) for f in frames}
    for line in (HERE / "frames.txt").read_text().splitlines()[1:]:
        _, s, e = line.split("\t")
        ok &= check(f"FDE {s}..{e}",
                    (int(s, 16), int(e, 16)) in fdes)

    # Raw-binary spot bytes.
    spots = {
        0x5FFABD0: bytes.fromhex("f30f1efa"),
        0x5FFABF9: bytes.fromhex("48837e2000"),
        0x5FFAC3B: bytes.fromhex("e8304a1d00"),
        0x5FFAC73: bytes.fromhex("488d3d5cdb44fa"),
        0x5FFAC83: bytes.fromhex("e898623f00"),
        0x5FFAC90: bytes.fromhex("bf28000000"),
        0x5FFACC1: bytes.fromhex("488d05d8514d00"),
        0x5FFACEE: bytes.fromhex("e8edef0900"),
        0x5FFAD15: bytes.fromhex("e8b6603f00"),
        0x5FFAD1A: bytes.fromhex("488b15ffed45fa"),
        0x5FFAD31: bytes.fromhex("488d15f0534d00"),
        0x5FFAD44: bytes.fromhex("e877a3d3ff"),
        0x5FFAD4B: bytes.fromhex("c70300000000"),
        0x5FFAD7C: bytes.fromhex("e87f55ffff"),
        0x5FFAD84: bytes.fromhex("e8070b0c00"),
        0x5FFAD95: bytes.fromhex("e876f9ffff"),
        0x5FFA710: bytes.fromhex("f30f1efa"),
        0x5FFA786: bytes.fromhex("488d3debaa5000"),
        0x5FFA790: bytes.fromhex("e83b6c3f00"),
        0x5FFA85A: bytes.fromhex("e8b13c0a00"),
        0x5FFA886: bytes.fromhex("e80556ffff"),
        0x5FFA918: bytes.fromhex("e8a3a7d3ff"),
        0x5FFA962: bytes.fromhex("e879f6ffff"),
        0x5FFAA27: bytes.fromhex("e8444c1d00"),
        0x5FFAA45: bytes.fromhex("e886380a00"),
        0x5FFAE10: bytes.fromhex("f30f1efa"),
        0x5FFAE30: bytes.fromhex("4883790802"),
        0x5FFAE63: bytes.fromhex("6681396964"),
        0x5FFAE40: bytes.fromhex("e8cbf8ffff"),
        0x5FFBA10: bytes.fromhex("f30f1efa"),
        0x5FFBDE0: bytes.fromhex("f30f1efa"),
        0x5FFBE10: bytes.fromhex("e8fbfbffff"),
        0x5FF9FE0: bytes.fromhex("f30f1efa"),
        0x60BB890: bytes.fromhex("f30f1efa"),
        0x60BB8B1: bytes.fromhex("c70700010101"),
        0x60BB8CC: bytes.fromhex("66894718"),
        0x5FF0300: bytes.fromhex("41554c8d6f10"),
        0x459B20: bytes.fromhex("0100000001000000"),
    }
    for va, want in spots.items():
        got = read_va(data, secs, va, len(want))
        ok &= check(f"spot bytes {va:#x}", got == want, got.hex())

    # Literals.
    for va, want in (
            (0x4487D6, b"ROT13"),
            (0x968090, b"Cannot add keys to CTREncryptionProvider"),
            (0x443890, b"ROT13BlockCipherOptions"),
            (0x433F9F, b"Cannot reset object "),
            (0x4487C0, b"Cannot make a shared "),
            (0x43FA43, b"BlockCipher"),
            (0x432138, b" from unguarded one "),
            (0x439466, b"Could not load "),
            (0x43A5F7, b"block_size")):
        got = read_va(data, secs, va, len(want))
        ok &= check(f"literal {va:#x} {want!r}", got == want)

    # Lea census (same scan as census.py).
    import census as census_mod
    refs = census_mod.scan_lea_refs(data, list(census_mod.EXPECTED_LEA))
    for addr, want in census_mod.EXPECTED_LEA.items():
        ok &= check(f"lea {addr:#x}",
                    sorted(refs[addr]) == sorted(want))
    for target, want in census_mod.EXPECTED_E8.items():
        got = census_mod.scan_e8_callers(data, target)
        ok &= check(f"E8 callers of {target:#x}",
                    sorted(got) == sorted(want))
    for target, sites in (
            (census_mod.RELEASE, census_mod.EXPECTED_E8_RELEASE_IN_PACKET),
            (census_mod.REGISTER_OPTIONS,
             census_mod.EXPECTED_E8_REGISTER_OPTIONS_IN_PACKET),
            (census_mod.CONFIGURE_HOST,
             census_mod.EXPECTED_E8_CONFIGURE_HOST_IN_PACKET),
            (census_mod.NULL_CONFIGURE,
             census_mod.EXPECTED_E8_NULL_CONFIGURE_IN_PACKET),
            (census_mod.STATUS_CTOR,
             census_mod.EXPECTED_E8_STATUS_CTOR_IN_PACKET)):
        got = census_mod.scan_e8_callers(data, target)
        for site in sites:
            ok &= check(f"E8 in-packet {target:#x} site {site:#x}",
                        site in got)

    # Vtable slots + typeinfos.
    relocs = census_mod.rela_dyn(data)
    for vtable, slots in census_mod.VTABLE_SLOTS.items():
        for slot, want in slots:
            got = census_mod.vtable_slot(data, secs, relocs, vtable, slot)
            ok &= check(f"vtable {vtable:#x} slot {slot}",
                        got == want, f"{got:#x}")
    for vtable, (typeinfo, name) in census_mod.TYPEINFOS.items():
        ti = relocs.get(vtable - 0x8)
        ok &= check(f"vtable {vtable:#x} typeinfo",
                    ti is not None and ti[2] == typeinfo)
        got_name = relocs.get(typeinfo + 0x8)
        ok &= check(f"typeinfo name {vtable:#x}",
                    got_name is not None
                    and census_mod.cstr(data, got_name[2]) == name)
    ok &= check("CTR vtable length 27",
                census_mod.vtable_len(data, secs, relocs,
                                      census_mod.VT_CTR) == 27)
    ok &= check("control-block vtable length 6",
                census_mod.vtable_len(data, secs, relocs,
                                      census_mod.VT_CTRL) == 6)
    for slot, want in ((census_mod.GOT_WRAPPER, census_mod.WRAPPER),
                       (census_mod.GOT_TWIN_WRAPPER,
                        census_mod.TWIN_WRAPPER)):
        got = relocs.get(slot)
        ok &= check(f"GOT slot {slot:#x}",
                    got is not None and got[0] == 8 and got[2] == want)

    # Semantic-only records: no per-instruction mnemonic list.
    records = json.loads((HERE / "records.json").read_text())
    blob = json.dumps(records)
    ok &= check("records semantic-only",
                '"mnemonic"' not in blob and '"instructions"' not in blob
                and '"opcodes"' not in blob)
    ok &= check("records full digest",
                records["artifact_sha256"] == DIGEST
                and len(records["artifact_sha256"]) == 64)

    # Model tests.
    suite = unittest.defaultTestLoader.discover(
        str(ROOT / "tests"), pattern="test_provider_dispatch_factory_115.py")
    result = unittest.TextTestRunner(stream=sys.stdout, verbosity=0).run(suite)
    ok &= check("model tests", result.wasSuccessful(),
                f"{result.testsRun} run, {len(result.failures)} failures, "
                f"{len(result.errors)} errors")

    print(f"\n{sum(1 for _, p, _ in CHECKS if p)}/{len(CHECKS)} checks passed")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
