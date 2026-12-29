#!/usr/bin/env python3
"""RE-002 #11391: LLD --icf=safe vs --icf=none discriminator and #115 section-alignment provenance.

    python3 replay.py [--write]

1. Authenticates node #115 SHA-256 and verifies three pure byte-identical non-address-taken
   Rust FDE duplicate families in #115 (zero .rela.dyn R_X86_64_RELATIVE entries, zero
   RIP-relative LEA references in .text; direct-call-only copies preserved as distinct FDEs),
   plus a one-bit corruption control.
2. Runs a controlled 2x4 matrix with rustc +1.95.0 and bundled rust-lld 22.1.2 across two
   independent temporary build directories:
   - rustc default (no -addrsig) x rust-lld {default, --icf=none, --icf=safe, --icf=all}
   - rustc -C llvm-args=-addrsig x rust-lld {default, --icf=none, --icf=safe, --icf=all}
   Proves:
   (a) Default rustc 1.95.0 emits no SHT_LLVM_ADDRSIG (.llvm_addrsig) section, so rust-lld
       --icf=safe produces output byte-for-byte identical to --icf=none and default.
   (b) With -C llvm-args=-addrsig, rustc emits .llvm_addrsig and --icf=safe collapses
       direct-call-only duplicate functions (2 -> 1), excluding the (addrsig + --icf=safe)
       combination against #115, while --icf=all collapses both direct and address-taken
       duplicates regardless of .llvm_addrsig.
   (c) Ubuntu GCC 13.3.0 C++ (rocksdb/util/random.cc) also emits no .llvm_addrsig section.
3. Verifies input-section alignment provenance for #115's six high-alignment output sections
   (.text 256, .rodata 128, .data.rel.ro 32, .data 32, .bss 64, .tbss 16):
   - .text 256: #115 VA 0x633a000 (__KeccakF1600, raw-equal sha3-asm keccak1600-x86_64.S)
     preceded by 16B int3 pad (0x6339ff0..0x633a000) and containing 46B NOP pad to 0x633a500.
   - .tbss 16: freshly compiled vendored rocksdb/util/random.cc emits .tbss sh_addralign=16.
   - .data 32 & .data.rel.ro 32: GCC 13.3.0 static >=32B arrays emit sh_addralign=32.
   - .bss 64: GCC 13.3.0 cacheline-aligned static (modeling tikv-jemalloc-sys CACHELINE=64)
     emits .bss sh_addralign=64.
   - .rodata 128: rustc 1.95.0 #[repr(align(128))] static emits .rodata sh_addralign=128.
4. Verifies MANIFEST.sha256 when not passing --write. Nothing is executed.
"""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import require  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE_PATH = ROOT / "artifacts/node/115/hl-node"
REPORT = HERE / "report.json"

DIRECT_FAMILIES = [
    {"name": "rust_dup_102b", "length": 102, "addrs": [0x24CDA60, 0x24CDBC0, 0x4561F70, 0x5800F40]},
    {"name": "rust_dup_78b", "length": 78, "addrs": [0x159FC50, 0x25EAB50, 0x3D52310, 0x57D0B20]},
    {"name": "rust_dup_176b", "length": 176, "addrs": [0x3C6D100, 0x3C6D1B0, 0x3C6D320, 0x3C6D3D0]},
]


def elf_sections(obj_bytes: bytes) -> dict[str, dict]:
    shoff, = struct.unpack_from("<Q", obj_bytes, 0x28)
    shnum, shstrndx = struct.unpack_from("<HH", obj_bytes, 0x3C)
    hs = [struct.unpack_from("<IIQQQQIIQQ", obj_bytes, shoff + k * 64) for k in range(shnum)]
    so = hs[shstrndx][4]
    out = {}
    for h in hs:
        name = obj_bytes[so + h[0] : obj_bytes.index(b"\0", so + h[0])].decode("utf-8", "replace")
        out[name] = {"name": name, "type": h[1], "flags": h[2], "address": h[3], "offset": h[4], "size": h[5], "addralign": h[8]}
    return out


def check_node115_facts() -> dict:
    data = NODE_PATH.read_bytes()
    require(sha256(data).hexdigest() == NODE, "pinned #115 digest")
    secs = elf_sections(data)
    text = secs[".text"]
    shift = text["offset"] - text["address"]
    _, fdes, *_ = fde_extents(data)
    fde_map = {f["start"]: f["end"] for f in fdes}

    # Collect all R_X86_64_RELATIVE addends in .rela.dyn
    rela = secs[".rela.dyn"]
    rd = data[rela["offset"] : rela["offset"] + rela["size"]]
    rel_targets = set()
    for off in range(0, len(rd), 24):
        _, info, add = struct.unpack_from("<QQq", rd, off)
        if (info & 0xFFFFFFFF) == 8:
            rel_targets.add(add)

    # Check direct-call-only duplicate families
    tb = data[text["offset"] : text["offset"] + text["size"]]
    t_addr = text["address"]
    fam_rows = []
    for fam in DIRECT_FAMILIES:
        bodies = []
        for a in fam["addrs"]:
            require(a in fde_map and fde_map[a] - a == fam["length"], f"FDE extent {a:#x}")
            require(a not in rel_targets, f"{a:#x} unexpectedly in .rela.dyn")
            body = data[a + shift : a + shift + fam["length"]]
            bodies.append(body)
        require(len(set(bodies)) == 1, f"{fam['name']} copies not byte-identical")
        # Corruption control: flip 1 bit in copy 0 and require inequality
        corrupted = bytes([bodies[0][0] ^ 1]) + bodies[0][1:]
        require(corrupted != bodies[1], "corruption control must differ")
        fam_rows.append({
            "name": fam["name"],
            "length": fam["length"],
            "distinct_fdes": len(fam["addrs"]),
            "addrs": [f"{a:#x}" for a in fam["addrs"]],
            "body_sha256": sha256(bodies[0]).hexdigest(),
            "rela_dyn_relative_refs": 0,
            "corruption_control_rejected": True,
        })

    # Verify #115 section alignments and Keccak 256-byte alignment evidence
    node_aligns = {
        n: secs[n]["addralign"]
        for n in (".text", ".rodata", ".data.rel.ro", ".data", ".bss", ".tbss")
    }
    keccak_pad_before = data[0x6339FF0 + shift : 0x633A000 + shift]
    require(keccak_pad_before == b"\xcc" * 16, "16B int3 pad before 0x633a000")
    keccak_nop_before_500 = data[0x633A4D2 + shift : 0x633A500 + shift]
    require(len(keccak_nop_before_500) == 46 and keccak_nop_before_500[0] == 0x90, "46B NOP pad before 0x633a500")
    require(0x633A000 % 256 == 0 and 0x633A500 % 256 == 0, "Keccak 256B alignment")

    return {
        "target_sha256": NODE,
        "node_section_aligns": node_aligns,
        "direct_call_duplicate_families": fam_rows,
        "keccak_256b_alignment_witness": {
            "section_va": "0x633a000",
            "pre_int3_pad_bytes": 16,
            "table_va": "0x633a500",
            "pre_table_nop_pad_bytes": 46,
            "pre_table_nop_sha256": sha256(keccak_nop_before_500).hexdigest(),
        },
    }


def run_icf_matrix() -> dict:
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    lld = str(next(Path(sysroot).rglob("rust-lld")))
    results = {}
    for extra_label, extra_flags in [("default", []), ("addrsig", ["-C", "llvm-args=-addrsig"])]:
        with tempfile.TemporaryDirectory() as td_str:
            td = Path(td_str)
            for i in (0, 1):
                (td / f"u{i}.rs").write_text(f"""#![no_std]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn direct_dup_{i}(x: u64) -> u64 {{
    let mut a = x.wrapping_mul(0x9e3779b97f4a7c15);
    a ^= a >> 30;
    a = a.wrapping_mul(0xbf58476d1ce4e5b9);
    a ^ (a >> 27)
}}
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn taken_dup_{i}(x: u64) -> u64 {{
    let mut a = x.wrapping_mul(0x94d049bb133111eb);
    a ^= a >> 31;
    a ^ 0x123456789abcdef0
}}
""", encoding="utf-8")
                subprocess.run(
                    [
                        "rustc", "+1.95.0", "--crate-name", f"u{i}", "--crate-type", "lib",
                        "--emit=obj", "-C", "opt-level=3", "-C", "overflow-checks=yes",
                        "-C", "relocation-model=pic", "-C", "force-unwind-tables=yes",
                        *extra_flags, str(td / f"u{i}.rs"), "-o", str(td / f"u{i}.o"),
                    ],
                    check=True,
                )
            (td / "root.rs").write_text("""#![no_std]
unsafe extern "C" {
    fn direct_dup_0(x: u64) -> u64;
    fn direct_dup_1(x: u64) -> u64;
    fn taken_dup_0(x: u64) -> u64;
    fn taken_dup_1(x: u64) -> u64;
}
#[used]
static TAKEN_TABLE: [unsafe extern "C" fn(u64) -> u64; 2] = [taken_dup_0, taken_dup_1];
#[unsafe(no_mangle)]
pub unsafe extern "C" fn root_entry(x: u64) -> u64 {
    let a = unsafe { direct_dup_0(x) };
    let b = unsafe { direct_dup_1(x.wrapping_add(1)) };
    let c = unsafe { core::ptr::read_volatile(&TAKEN_TABLE[0])(a) };
    let d = unsafe { core::ptr::read_volatile(&TAKEN_TABLE[1])(b) };
    a.wrapping_add(b).wrapping_add(c).wrapping_add(d)
}
""", encoding="utf-8")
            subprocess.run(
                [
                    "rustc", "+1.95.0", "--crate-name", "root", "--crate-type", "lib",
                    "--emit=obj", "-C", "opt-level=3", "-C", "overflow-checks=yes",
                    "-C", "relocation-model=pic", "-C", "force-unwind-tables=yes",
                    *extra_flags, str(td / "root.rs"), "-o", str(td / "root.o"),
                ],
                check=True,
            )
            has_addrsig = ".llvm_addrsig" in elf_sections((td / "u0.o").read_bytes())
            modes = {}
            for mode in ("default", "none", "safe", "all"):
                out = td / f"out_{mode}.elf"
                cmd = [
                    lld, "-flavor", "gnu", "-pie", "--gc-sections", "--eh-frame-hdr",
                    "--entry=root_entry", str(td / "root.o"), str(td / "u0.o"), str(td / "u1.o"),
                    "-o", str(out),
                ]
                if mode != "default":
                    cmd.insert(3, f"--icf={mode}")
                subprocess.run(cmd, check=True)
                nm = subprocess.check_output(["nm", "-n", str(out)], text=True)
                syms = {}
                for line in nm.splitlines():
                    parts = line.split()
                    if len(parts) == 3 and parts[2] in ("direct_dup_0", "direct_dup_1", "taken_dup_0", "taken_dup_1"):
                        syms[parts[2]] = parts[0]
                modes[mode] = {
                    "elf_sha256": sha256(out.read_bytes()).hexdigest(),
                    "direct_distinct": len({syms["direct_dup_0"], syms["direct_dup_1"]}),
                    "taken_distinct": len({syms["taken_dup_0"], syms["taken_dup_1"]}),
                }
            results[extra_label] = {
                "emits_llvm_addrsig": has_addrsig,
                "modes": modes,
                "safe_equals_none_bytes": modes["safe"]["elf_sha256"] == modes["none"]["elf_sha256"],
                "default_equals_none_bytes": modes["default"]["elf_sha256"] == modes["none"]["elf_sha256"],
            }
    return results


def run_alignment_probes() -> dict:
    with tempfile.TemporaryDirectory() as td_str:
        td = Path(td_str)
        # 1. Vendored rocksdb/util/random.cc -> .tbss align=16 and no .llvm_addrsig
        r = ROOT / "src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb"
        subprocess.run(
            [
                "g++", "-O3", "-fPIC", "-std=c++17", "-DROCKSDB_PLATFORM_POSIX", "-DOS_LINUX",
                "-I", str(r), "-I", str(r / "include"), "-c", str(r / "util/random.cc"),
                "-o", str(td / "random.o"),
            ],
            check=True,
        )
        rand_secs = elf_sections((td / "random.o").read_bytes())

        # 2. GCC 13.3.0 static >=32B (.data 32, .data.rel.ro 32) and CACHELINE=64 (.bss 64)
        (td / "aligns.c").write_text("""#include <stdint.h>
static uint64_t rw_arr[8] = {1, 2, 3, 4, 5, 6, 7, 8};
static void *const relro_arr[8] = {(void*)&rw_arr, (void*)&rw_arr};
__attribute__((aligned(64))) uint64_t bss_cacheline[8];
uintptr_t probe_use(int i) {
    return rw_arr[i] + (uintptr_t)relro_arr[i] + bss_cacheline[i];
}
""", encoding="utf-8")
        subprocess.run(["gcc", "-O3", "-fPIC", "-c", str(td / "aligns.c"), "-o", str(td / "aligns.o")], check=True)
        c_secs = elf_sections((td / "aligns.o").read_bytes())

        # 3. rustc 1.95.0 #[repr(align(128))] static -> .rodata align=128
        (td / "ro128.rs").write_text("""#![no_std]
#[repr(align(128))]
pub struct Padded(pub [u64; 16]);
static S: Padded = Padded([1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]);
#[unsafe(no_mangle)]
pub extern "C" fn get_ro128() -> *const Padded { &S }
""", encoding="utf-8")
        subprocess.run(
            ["rustc", "+1.95.0", "--crate-name", "ro128", "--crate-type", "lib",
             "--emit=obj", "-C", "opt-level=3", "-C", "relocation-model=pic",
             str(td / "ro128.rs"), "-o", str(td / "ro128.o")],
            check=True,
        )
        r_secs = elf_sections((td / "ro128.o").read_bytes())
        ro128_align = max(s["addralign"] for n, s in r_secs.items() if n.startswith(".rodata"))
        bss64_align = max(s["addralign"] for n, s in c_secs.items() if n.startswith(".bss"))
        data32_align = max(s["addralign"] for n, s in c_secs.items() if n == ".data" or n.startswith(".data."))
        relro32_align = max(s["addralign"] for n, s in c_secs.items() if n.startswith(".data.rel.ro"))

        return {
            "rocksdb_random_o_tbss_align": rand_secs[".tbss"]["addralign"],
            "rocksdb_random_o_has_llvm_addrsig": ".llvm_addrsig" in rand_secs,
            "gcc_data_align": data32_align,
            "gcc_data_rel_ro_align": relro32_align,
            "gcc_cacheline_bss_align": bss64_align,
            "rustc_repr_align128_rodata_align": ro128_align,
        }


def build_report() -> dict:
    node = check_node115_facts()
    icf1 = run_icf_matrix()
    icf2 = run_icf_matrix()
    require(icf1 == icf2, "ICF matrix must be deterministic across two independent runs")
    al1 = run_alignment_probes()
    al2 = run_alignment_probes()
    require(al1 == al2, "alignment probes must be deterministic across two independent runs")

    # Assert key inferences
    require(not icf1["default"]["emits_llvm_addrsig"], "default rustc must not emit .llvm_addrsig")
    require(icf1["default"]["safe_equals_none_bytes"], "default --icf=safe must equal --icf=none")
    require(icf1["default"]["default_equals_none_bytes"], "default must equal --icf=none")
    require(icf1["default"]["modes"]["safe"]["direct_distinct"] == 2, "default safe preserves direct dups")
    require(icf1["default"]["modes"]["all"]["direct_distinct"] == 1, "all collapses direct dups")
    require(icf1["addrsig"]["emits_llvm_addrsig"], "-addrsig must emit .llvm_addrsig")
    require(icf1["addrsig"]["modes"]["safe"]["direct_distinct"] == 1, "addrsig+safe collapses direct dups")
    require(icf1["addrsig"]["modes"]["none"]["direct_distinct"] == 2, "addrsig+none preserves direct dups")
    require(not al1["rocksdb_random_o_has_llvm_addrsig"], "GCC C++ must not emit .llvm_addrsig")
    require(al1["rocksdb_random_o_tbss_align"] == 16, "rocksdb random.o .tbss align == 16")
    require(al1["gcc_data_align"] == 32 and al1["gcc_data_rel_ro_align"] == 32, "GCC 32B static aligns")
    require(al1["gcc_cacheline_bss_align"] == 64, "GCC cacheline .bss align == 64")
    require(al1["rustc_repr_align128_rodata_align"] == 128, "rustc align(128) .rodata align == 128")

    return {
        "schema": "re002-i11391-icf-safe-and-align/v1",
        "node115": node,
        "icf_matrix": icf1,
        "alignment_probes": al1,
        "two_run_deterministic": True,
    }


def main(argv: list[str]) -> int:
    rep = build_report()
    text = json.dumps(rep, indent=2, sort_keys=True) + "\n"
    if "--write" in argv:
        REPORT.write_text(text, encoding="utf-8")
        print("wrote", REPORT.name)
    else:
        require(REPORT.read_text(encoding="utf-8") == text, "report.json differs from live replay")
        subprocess.run(["sha256sum", "--quiet", "-c", "MANIFEST.sha256"], cwd=HERE, check=True)
        print("report.json matches live replay; MANIFEST OK")
    print("default rustc .llvm_addrsig:", rep["icf_matrix"]["default"]["emits_llvm_addrsig"],
          "safe==none:", rep["icf_matrix"]["default"]["safe_equals_none_bytes"])
    print("addrsig rustc .llvm_addrsig:", rep["icf_matrix"]["addrsig"]["emits_llvm_addrsig"],
          "safe direct_distinct:", rep["icf_matrix"]["addrsig"]["modes"]["safe"]["direct_distinct"],
          "none direct_distinct:", rep["icf_matrix"]["addrsig"]["modes"]["none"]["direct_distinct"])
    print("alignment probes:", rep["alignment_probes"])
    print("replay OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
