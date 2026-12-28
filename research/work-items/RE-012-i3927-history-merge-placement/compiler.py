# SPDX-License-Identifier: MIT
"""Lower two independently compiled Rust history merges. No target image input."""
from hashlib import sha256
from pathlib import Path
import re
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
MAP = HERE.parents[2] / "src/node115-base/src/l1_map.rs"
RUSTC = ["rustc", "+1.95.0", "--edition=2024", "--crate-name=history", "-Copt-level=3",
         "-Ccodegen-units=16", "-Coverflow-checks=yes", "-Cllvm-args=-import-instr-limit=50",
         "--emit=llvm-ir", "model.rs"]
LLC = ["llc", "-trap-unreachable", "-no-trap-after-noreturn", "-O3", "-function-sections",
       "-data-sections", "-x86-relax-relocations=false", "-relocation-model=pic", "-filetype=obj"]
# The transformations below use the local SSA names from these two exact Rust IR bodies.
INPUTS = {"32762ae9635d731a2b26319f9847bc272ae3a840e70a5373dca0bf70bc73f777": "stake",
          "a0f12c5635e16ec81beacbcabf748d2eca07555e263faa1ca911a8f8bd31f56f": "jail"}


def copy(dst, src, count):
    return (f"  call void @llvm.memcpy.p0.p0.i64(ptr align 8 %{dst}, ptr align 8 %{src}, "
            f"i64 {count}, i1 false)\n")


def life(name, event):
    return f"  call void @llvm.lifetime.{event}.p0(ptr nonnull %{name})\n"


def entry(body, first):
    """Copy a large vacant entry as one value. Read compact fields only in their own arm."""
    lines = body.splitlines(keepends=True)

    def index(key):
        i, = [n for n, line in enumerate(lines) if key in line]
        return i

    # The large path stores the pointer, pointer, word and two-word suffix
    # from contiguous offsets 8..48 of the same Entry. No stores intervene.
    call = index("; call alloc::collections::btree::map::entry::VacantEntry")
    lines[call-4:call] = [copy("_9.i", first, 40)]
    del lines[index(" = load <2 x i64>, ptr %slot")]
    loads = [lines.pop(index(f"%slot.sroa.{n}.0.copyload = load")) for n in (3, 4, 5)]
    compact = index(" = icmp ne ptr %slot.sroa.3")
    lines[compact:compact] = loads
    # The removed vector load leaves a gap in LLVM's unnamed value numbering.
    return re.sub(r"%(\d+)\b", r"%v.\1", "".join(lines))


def jail(body):
    body = entry(body, "0")
    # The occupied arm has loaded all three fields by the start of the
    # clone. End the entry borrow here so its slot can hold the dying cursor.
    end = life("e", "end")
    body = body.replace(end, "")
    for marker in (life("_11", "start"), life("_17", "end")):
        body = body.replace(marker, end + marker)
    # Keep the zero length of an empty set even when its root alone
    # suffices for drop. The vacant clone already initializes both fields.
    line, = [s for s in body.splitlines(True) if "store ptr null, ptr %_11," in s]
    return body.replace(line, line + "  store i64 0, ptr %self1.sroa.5.0.self.sroa_idx.i, align 8\n")


def weights(body, name, out, tail, length, compact, join):
    """Join both map clones as a first word plus 24 bytes, preserving the unwind owner."""
    data, buf = name + ".tail", name + ".buf"
    body = body.replace("start:\n", f"start:\n  %{data} = alloca [24 x i8], align 8\n"
                                    f"  %{buf} = alloca [32 x i8], align 8\n")
    # Redirect tree sret, including its empty path, into the payload.
    body = body.replace(f"  %{length} = getelementptr inbounds nuw i8, ptr %{out}, i64 24",
                        f"  %{length} = getelementptr inbounds nuw i8, ptr %{data}, i64 16\n"
                        f"  %{buf}.tail = getelementptr inbounds nuw i8, ptr %{buf}, i64 8")
    start = "  call void @llvm.lifetime.start.p0(ptr nonnull %" + out + ")"
    body = body.replace(start, life(data, "start") + start)
    body = body.replace(f"store ptr null, ptr %{tail},", f"store ptr null, ptr %{data},")
    body = body.replace(f"dereferenceable(24) %{tail},", f"dereferenceable(24) %{data},")
    tag, = [s for s in body.splitlines(True) if f"store i64 -9223372036854775808, ptr %{out}," in s]
    tree = body[:body.index(tag)].splitlines()[-1].split(":")[0]
    body = body.replace(tag, "")
    # For VecDeque, split the four returned words into capacity and payload.
    call, = [s for s in body.splitlines(True) if "vec_deque" in s and f"dereferenceable(32) %{out}," in s]
    body = body.replace(call, life(buf, "start") + call.replace(f"%{out},", f"%{buf},")
                        + f"  %{name}.size = load i64, ptr %{buf}, align 8\n"
                        + copy(data, buf + ".tail", 24) + life(buf, "end"))
    label, = [s for s in body.splitlines(True) if s.startswith(join + ":")]
    return body.replace(label, label + f"  %{name}.len = phi i64 [ -9223372036854775808, %{tree} ], "
                        f"[ %{name}.size, %{compact} ]\n  store i64 %{name}.len, ptr %{out}, align 8\n"
                        + copy(tail, data, 24) + life(data, "end"))


def stake(body):
    # Forward the vacant clone to insertion instead of duplicating all 56 bytes.
    body = re.sub(r"^  (%_17 = alloca|call void @llvm.lifetime\..*%_17\)|call void @llvm.memcpy.*%_17,).*\n",
                  "", body, flags=re.M)
    body = entry(re.sub(r"%_17\b", "%v", body), "2")
    body = weights(body, "oc", "_2.i", "v.6", "v.10", "bb6.i7", "bb3.i8")
    body = weights(body, "new", "_2.i14", "v.0", "v.8", "bb6.i15", "bb3.i16")
    # The discarded snapshot's first word is still available from the
    # map join. Carry it past the set clone, move both 24-byte payloads,
    # then materialize the complete object for its destructor.
    body = body.replace("start:\n", "start:\n  %discard = alloca [56 x i8], align 8\n")
    body = body.replace("  %v.0 = getelementptr", "  %discard.tail = getelementptr inbounds nuw i8, "
                        "ptr %discard, i64 8\n  %v.0 = getelementptr")
    body = body.replace("%_11 = alloca [56 x i8]", "%_11 = alloca [48 x i8]")
    body = body.replace("ptr %_11, i64 32\n", "ptr %_11, i64 24\n")
    old, = [s for s in body.splitlines(True) if "dereferenceable(56) %_11, ptr" in s]
    body = body.replace(old, copy("_11", "v.6", 24))
    marker = "; call core::ptr::drop_in_place<history::Stakes>"
    body = body.replace(marker, life("discard", "start") + copy("discard.tail", "_11", 48)
                        + "  store i64 %oc.len, ptr %discard, align 8\n" + marker, 1)
    body = body.replace("dereferenceable(56) %_11)", "dereferenceable(56) %discard)")
    return body.replace(life("_11", "end"), life("discard", "end") + life("_11", "end"))


def lower(body):
    digest = sha256(body.encode()).hexdigest()
    if digest not in INPUTS:
        raise ValueError("unexpected merge IR " + digest)
    return (jail if INPUTS[digest] == "jail" else stake)(body)


def rebuild(tmp):
    shutil.copyfile(HERE / "model.rs", tmp / "model.rs")
    shutil.copyfile(MAP, tmp / "l1_map.rs")
    subprocess.run(RUSTC, cwd=tmp, check=True)
    outputs, changed = [], {}
    for p in sorted(tmp.glob("*.ll")):
        text = p.read_text()
        for body in re.findall(r"^define [^\n]*History[^\n]*6extend[^\n]*\n.*?^}", text, re.M | re.S):
            revised = lower(body)
            changed[sha256(body.encode()).hexdigest()] = sha256(revised.encode()).hexdigest()
            text = text.replace(body, revised)
        p.write_text(text)
        obj = p.with_suffix(".o")
        subprocess.run([*LLC, p.name, "-o", obj.name], cwd=tmp, check=True)
        outputs.append(obj.read_bytes())
    if changed.keys() != INPUTS.keys():
        raise ValueError("missing merge IR")
    return outputs, changed
