from pathlib import Path
import importlib.util, subprocess
here = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("events", here.parent/"RE-008-i3926-mempool-event-reports/build.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
def deps(out,p):
    target = out/"deps"
    config=(p/"Cargo.toml")
    import tomllib
    for pkg in tomllib.loads((p/"Cargo.lock").read_text(encoding="utf-8"))["package"]:
        if "source" in pkg:
            name=pkg["name"]+"-"+pkg["version"]
            path=next(Path("src").glob("*/vendor/"+name)).resolve()
            with config.open("a") as f: print(pkg["name"],'= { path = "'+str(path)+'" }',file=f)
    subprocess.run(["cargo","+1.95.0","update","--offline","-p","tikv-jemallocator"],cwd=p,check=True)
    subprocess.run(["cargo","+1.95.0","build","--offline","--locked","--release","--workspace","--target-dir",target,"-j2"],cwd=p,check=True)
    return target/"release/deps"
m.tools.deps=deps
source=m.model().replace("fn retain() {","fn retain() { black_box(reject_local as *const ()); black_box(reject_remote as *const ());").replace("node_ip: Ipv4Addr","node_ip: NodeIp")
m.model=lambda: source+(here/"pair.rs").read_text(encoding="utf-8")

def build(out):
    p = m.q.stream.prepare(out)
    m.specialize(p)
    from extend import extend
    extend(p)
    s = out / "src"
    args = m.compile_node(p, m.libs(out, p, ""), s, tests=False)

    def trace(name, flags):
        return m.q.link(s, args, s/name, ["-Cllvm-args=-pass-remarks=inline", *flags],
                        capture=True).splitlines()

    pilot = trace("pilot", ["-Cllvm-args=-inline-threshold=510"])
    labels = [line for line in pilot if "12begin_tagged" in line and
              "inlined into '_ZN4base7records3put" in line and "15rejected_fields" in line]
    writers = {line.split("inlined into '")[1].split("'")[0] for line in labels}
    assert len(writers) == len(labels) == 2
    default = trace("default", [])
    chosen = [line for line in default if any("inlined into '"+w+"'" in line for w in writers)
              and not ("extend_from_slice" in line and "end_array" in line)]
    profile = s/"selection"
    profile.write_text("\n".join(chosen + labels)+"\n", encoding="utf-8")
    print("inline decisions", len(chosen), "plus headers", len(labels))
    trace("live", [f"-Cllvm-args=-cgscc-inline-replay={profile} -cgscc-inline-replay-fallback=NeverInline"])
    return s/"live"

if __name__ == "__main__":
    import tempfile
    from check import compare
    with tempfile.TemporaryDirectory(dir=here.parents[2]/"work") as folder:
        compare(build(Path(folder)))
