import os, subprocess, sys
T = os.environ["TMPDIR"] + "/hfs"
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
for lane in ("axum-cgu1", "f16-vtbin", "f16-vtbin-cgu1"):
    run("rustc +1.95.0 --version" if lane == "axum-cgu1" else "true", P)
    run(B % (T, lane), os.path.join(P, "harness", lane))
run("python3 census.py --generate " + " ".join("%s=%s/%s/release/deps" % (l, T, l) for l in ("axum-cgu1", "f16-vtbin", "f16-vtbin-cgu1")), P)
run("python3 census.py --verify", P)
run("python3 typeid_check.py", P)
run("sha256sum bodies.bin census.json typeid.json", P)
