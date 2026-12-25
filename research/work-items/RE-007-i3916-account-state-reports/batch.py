"""Rebuild the ordered #115 account report and two compiler controls offline."""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import build as base

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
import fixture


def select(trace):
    """A partial or interleaved compiler trace cannot define a replay."""
    candidates, closings, owners = [], [], set()
    pattern = re.compile(r"'([^']+)' inlined into '([^']+7records11put_account17h[^']+)'")
    for line in trace.splitlines():
        hit = pattern.search(line)
        if not hit:
            continue
        if (not line.startswith("remark: ") or line.count("remark:") != 1
                or line.count("inlined into") != 1 or " at callsite " not in line
                or not line.endswith(";")):
            return None
        owners.add(hit[2])
        candidates.append(line)
        if "17extend_from_slice" in hit[1] and "Formatter9end_array17" in line:
            origin = re.search(r"10emit_batch17h[a-z0-9]+E:(\d+):", line)
            if origin:
                closings.append((int(origin[1]), line))
    if len(owners) != 1 or len(closings) != 4 or len(candidates) != 39:
        return None
    offsets = sorted(n for n, _ in closings)
    if offsets[0] == offsets[1]:
        return None
    # Keep the first Diff close as a slice append. The remaining
    # elements use a separate loop in tail().
    skip = min(closings)[1]
    selected = [line for line in candidates if line != skip]
    if len(selected) != 38:
        return None
    return selected, offsets


def replay(folder, args):
    # A ThinLTO diagnostic can interleave with another compiler remark.
    # Collect one complete trace per program. Never combine partial runs.
    for attempt in range(6):
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            trace = base.q.link(folder, args, Path(tmp)/"pilot",
                                ["-Cllvm-args=-pass-remarks=inline"], capture=True)
        decision = select(trace)
        if decision is not None:
            break
        print("incomplete compiler trace", attempt+1)
    else:
        raise ValueError("no complete report trace")
    selected, offsets = decision
    print("endings", offsets, "replayed", len(selected))
    plan = folder / "selected.log"
    plan.write_text("".join(line+"\n" for line in selected))
    dest = folder / "live"
    base.q.link(folder, args, dest, [
        f"-Cllvm-args=-cgscc-inline-replay={plan} -cgscc-inline-replay-fallback=NeverInline"
    ])
    return dest


def ordered_row():
    """Reuse the initial model, changing only the iterator and the two entry points."""
    data = (HERE / "row.rs").read_text()
    for old, new in (
        ("{put, Liner, Writer}", "{put_account, Liner, Writer}"),
        ("pub fn iter(&self) -> impl Iterator<Item = (&K, &V)>", "pub fn iter(&self) -> Iter<'_, K, V>"),
        ("s.collect_seq(self.iter())", """// Prepare the map iterator in a caller slot. Both variants fill
        // it before the serializer asks for its size hint.
        let mut values = None;
        self.with_iter(&mut values);
        s.collect_seq(values.unwrap())"""),
        ("w.write(now, row)", "w.write_account(now, row)"),
        ("put(l, now, row)", "put_account(l, now, row)"),
    ):
        data = base.tools.replace_once(data, old, new)
    return data+"\n"+(HERE / "view.rs").read_text()


def build_link(libs, p, dest, reply):
    dest.mkdir()
    shutil.copytree(p / "node/src", dest / "src")
    source = dest / "src/lib.rs"
    source.write_text(source.read_text()+"\npub mod diag;\n")
    (dest / "src/diag.rs").write_text(ordered_row())
    if reply:
        text = (base.HERE / "check.rs").read_text()+"\n"+(HERE / "direct.rs").read_text()
        (dest / "main.rs").write_text(text)
    else:
        main = (p / "hl/src/main.rs").read_text()
        (dest / "main.rs").write_text(base.tools.replace_once(
            main, "fn main() {", "fn main() {\n    node::diag::retain();"))
    opts = [*libs, "-Cdebuginfo=line-tables-only", "-Cllvm-args=-threads=1", "--cfg", "prepared"]
    subprocess.run([*opts, "--crate-name=node", "--crate-type=rlib", "-Ccodegen-units=5",
                    "-Clinker-plugin-lto", "src/lib.rs"], cwd=dest, check=True)
    args = [*opts, "--crate-name=hl", "-Clto=thin", "-Csave-temps", "--extern=node=libnode.rlib",
            *(["--test", *reply] if reply else [])]
    return replay(dest, args)


def control_source(text):
    """Move iteration into the caller and leave the body of a single item unchanged."""
    call = "tri!(self.tail(iter))"
    start = text.index("    #[inline]\n    fn tail<'a, I: AccountRecord>")
    top = base.tools.replace_once(text[:start], call, """for next in iter {
                tri!(self.send_item(next));
            }
            &mut *self.writer""")
    _, block = text[start:].split("        for next in iter {\n")
    body, _ = block.split("        }\n        Ok(&mut *self.writer)")
    return top+"""    #[inline(always)]
    fn send_item<I: AccountRecord>(&mut self, next: &I) -> Result<()> {
"""+body+"""        Ok(())
    }
}
"""


def write_source(probe, where, value):
    path = probe / where
    path.write_text(path.read_text()+"\n"+value)


def check_old(folder, verifier):
    app, funcs, _ = verifier.program(folder)
    key, obj, sec = verifier.named(funcs, "4diag9report_at17h")
    kind, index, add = obj.relocations(sec)[1]
    writer = verifier.p.symbol(obj.symbol(index))
    verifier.require((kind, add) == (4, -4) and "records3put" in writer, "previous writer")
    pc = app.symbols[key]
    live = app.body(pc, len(obj.section(sec)))
    verifier.require(live[0] == 0xE9 and verifier.r.destination(live, pc, 1) == app.symbols[writer],
                     "previous caller")
    (owner, part), = funcs[writer]
    old = owner.section(part)
    verifier.require(len(old) == 3606 and old == (base.HERE / "writer.bin").read_bytes(),
                     "earlier unequal writer")
    print("historical writer", len(old), verifier.r.sha(old))


def build(out, repeat, controls):
    cases = fixture.fixture()
    reply = base.reference(out)
    p = base.q.stream.prepare(out)
    if controls:
        stock = base.compile_app(base.libraries(out, p, "stock"), p, out / "stock", reply, prepared=False)
        base.exercise(stock, cases)
    base.integer_calls(p)
    base.specialize(p)
    if controls:
        previous = base.compile_app(base.libraries(out, p, "before"), p, out / "before", [])
    entry = p / "vendor/serde_json-1.0.154/src/account_entry.rs"
    starter = entry.read_text()
    write_source(p, "base/src/records.rs", (HERE / "sink.rs").read_text())
    account = (HERE / "account.rs").read_text()
    if controls:
        entry.write_text(starter+"\n"+control_source(account))
        altered = build_link(base.libraries(out, p, "item"), p, out / "item", reply)
        base.exercise(altered, cases)
    entry.write_text(starter+"\n"+account)
    libs = base.libraries(out, p, "batch")
    live = build_link(libs, p, out / "tested", reply)
    base.exercise(live, cases)
    if repeat:
        other = build_link(libs, p, out / "retained", [])
    # All programs and compiler choices precede access to the comparison image.
    import verify_report as check
    from origins import WRITER, origins, r, require

    origins()
    for name, data in cases.items():
        print("identical output", name, data.count(b"\n"), len(data), r.sha(data))
    result = check.inspect(live, ordered=True)
    if repeat:
        require(result == check.inspect(other, ordered=True), "retained comparison changed")
        print("tested and retained programs agree")
    (raw, entry), hashes, outside = result
    prior = json.loads((base.HERE / "records.json").read_bytes())
    require(prior["verified"] == {hex(a): digest for a, digest in hashes.items() if a != WRITER},
            "supporting compiler objects changed")
    if controls:
        check_old(previous, check)
        (control, negative), siblings, edges = check.inspect(altered, ordered=True, control=True)
        require(siblings == {a: value for a, value in hashes.items() if a != WRITER}, "control helpers")
        require(edges == outside, "control boundaries")
    else:
        control = (HERE / "control.bin").read_bytes()
        negative = dict(entry, comparison=check.p.compare(control, r.body(WRITER), entry["relocations"]),
                        source_body_sha256=r.sha(control))
    delta = check.schedule(check.place(control, WRITER, entry["relocations"]), r.body(WRITER))
    require(delta == negative["comparison"]["non_relocation_difference_offsets"], "control placement")
    short = dict(source_body_sha256=r.sha(control), comparison=negative["comparison"])
    require(negative == {**entry, **short}, "shared fields and unwind data")
    doc = dict(sha256=r.SHA, records=[entry], control=short,
               verified={hex(k): v for k, v in sorted(hashes.items())}, external=outside)
    return {"batch.bin": raw, "control.bin": control, "batch.json": (json.dumps(doc, indent=2)+"\n").encode()}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeat", action="store_true")
    parser.add_argument("--controls", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write and not (args.repeat and args.controls):
        parser.error("--write requires --repeat and --controls")
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        files = build(Path(tmp), args.repeat, args.controls)
    from origins import require, r
    for name, data in files.items():
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, "regeneration drift " + name)
        print(r.sha(data), name)


if __name__ == "__main__":
    main()
