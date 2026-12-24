# SPDX-License-Identifier: MIT
"""Rebuild and check the full-size misses of the 307-byte lookup. No target execution."""
import io
import json
from pathlib import Path
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile
from verify import HERE, Image, SHA, check, digest, lsda

SOURCE = Path("research/work-items/RE-006-node115-orderbook-fde-rebuild/lib_jem.rs")
SOURCE_SHA = "25a240e6c0b12024dfbc05b6efb9408dd3c6bafdb4bad5dfd4b1a5ee52077bf4"
FLAGS = ["normal","disable-early-taildup","disable-tail-duplicate","tail-dup-size=0",
         "tail-dup-placement=false"]
RUST = ("rustc +1.95.0 --target x86_64-unknown-linux-gnu -C opt-level=3 -C overflow-checks=yes "
        "-C relocation-model=pie -C codegen-units=1 -C embed-bitcode=yes --edition 2021").split()


def sources(split):
    check(digest(SOURCE.read_bytes()) == SOURCE_SHA, "source drift")
    lines = SOURCE.read_text().splitlines(True)
    alloc = "".join(lines[7:54])
    library = ("#![no_std]\nextern crate alloc; use alloc::vec::Vec;\n"
               + ("" if split else alloc)
               + "pub struct Book([u64;36]);\n" + "".join(lines[635:646]))
    root = (alloc if split else "") + (
        "#[no_mangle] pub fn keep() {std::hint::black_box(probe::book_refs as *const ());}\n")
    return library,root


def build(split, flag):
    library, root = sources(split)
    with tempfile.TemporaryDirectory() as tmp:
        def run(args):
            return subprocess.check_output(args,cwd=tmp)
        Path(tmp,"probe.rs").write_text(library)
        Path(tmp,"main.rs").write_text(root)
        run(RUST + ["--crate-type","rlib","probe.rs","-o","libprobe.rlib"])
        extra = [] if flag=="normal" else ["-C","llvm-args=--"+flag]
        run(RUST + ["--crate-type","staticlib","main.rs","--extern","probe=libprobe.rlib",
                    "-C","lto=thin","--emit=link"] + extra + ["--out-dir","."])
        members = [m for m in run(["ar","t","libmain.a"]).decode().splitlines()
                   if "libprobe." in m and m.endswith("rcgu.o")]
        check(len(members)==1, "ambiguous probe object")
        return run(["ar","p","libmain.a",members[0]])


def report(make):
    with open(lsda.TARGET,"rb") as stream:
        target = Image(stream).record(0x2360700)
    check(target["size"]==307, "wrong target extent")
    attempts = []
    bodies = {}
    for split in (False,True):
        library, root = sources(split)
        for flag in (FLAGS[:3] if split else FLAGS):
            elf = ELFFile(io.BytesIO(make(split,flag)))
            symbols = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                       if "ob_book_refs_t2360700" in s.name and s["st_info"]["type"]=="STT_FUNC"]
            check(len(symbols)==1,"missing or ambiguous function")
            fn, = symbols
            section = elf.get_section(fn["st_shndx"])
            body = section.data()
            check(fn["st_value"]==0 and fn["st_size"]==len(body),"nonexclusive section")
            check(len(body)!=target["size"],"new equal-extent candidate needs independent review")
            bodies[digest(body)]=body.hex()
            attempts.append(dict(split=split, flag=flag, size=len(body), body_sha256=digest(body),
                                 library=digest(library.encode()), root=digest(root.encode())))
    return dict(target_sha256=SHA, target=target, attempts=attempts, unplaced_bodies=bodies)


if __name__ == "__main__":
    result = report(build)
    check(result==json.loads((HERE/"bookrefs.json").read_text()), "probe output changed")
    print("RE-006 #3915 node #115",SHA)
    print("0x2360700 extent 307")
    for row in result["attempts"]:
        print("split",row["split"],row["flag"],row["size"],row["body_sha256"])
    print("unaligned extent misses 8/8")
