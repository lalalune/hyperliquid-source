import os, subprocess, sys
T = os.environ["TMPDIR"] + "/hpc"
P = os.path.dirname(os.path.abspath(__file__))
log = open(os.path.join(P, "offline.log"), "w")
def run(cmd, cwd):
    rel = os.path.relpath(cwd, P)
    log.write("$ cd " + rel + " && " + cmd.replace(T, "<tmp>") + "\n")
    r = subprocess.run(cmd, shell=True, cwd=cwd, capture_output=True, text=True)
    out = (r.stdout + r.stderr).replace(T, "<tmp>").replace(os.path.expanduser("~"), "~")
    lines = [l for l in out.splitlines() if not l.strip().startswith(("Compiling", "Downloaded", "Locking"))]
    log.write("\n".join(lines) + "\n[exit %d]\n" % r.returncode)
    log.flush()
    if r.returncode:
        sys.exit(r.returncode)
B = "CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=%s/%s RUSTFLAGS=\"-C save-temps\" cargo +1.95.0 build --release --offline --locked"
run("rustc +1.95.0 --version", P)
run(B % (T, "f16-body-cgu2"), os.path.join(P, "harness", "f16-body-cgu2"))
run("python3 census.py --generate f16-body-cgu2=%s/f16-body-cgu2/release/deps" % T, P)
run("python3 census.py --verify", P)
run("sha256sum bodies.bin census.json", P)
