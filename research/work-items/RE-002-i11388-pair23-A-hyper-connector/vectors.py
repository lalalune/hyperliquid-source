"""Test a scratch copy of the licensed fork against archived #115 observations."""
import ast
import csv
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
EVIDENCE = Path("research/work-items/RE-002-i3929-hyper-fork-patch-emulation")
FILES = {
    "vectors.tsv": "7e92ca2a99e4335ec875d59cc1e1539d8a0f85cd5532b025c3b06b919168640c",
    "emulate.py": "b30303e386d2c9b63682a84a839d5fb80092f5c6b451592340afef8ec95508c0",
}


def address(value):
    family, host, port = value.split(":")
    if family == "v6":
        host = f"[{ipaddress.IPv6Address(int(host, 16))}]"
    else:
        assert family == "v4"
        ipaddress.IPv4Address(host)
    return f'"{host}:{int(port)}".parse::<SocketAddr>().unwrap()'


def option(value):
    return "None" if value is None else f"Some({address(value)})"


def vector(rows):
    return "vec![" + ",".join(address(row) for row in rows) + "]"


def cases():
    for name, checksum in FILES.items():
        assert hashlib.sha256((EVIDENCE / name).read_bytes()).hexdigest() == checksum
    # Only literal fixtures are read. Do not import or run the emulation module.
    fixtures = {
        row.target.id: ast.literal_eval(row.value)
        for row in ast.parse((EVIDENCE / "emulate.py").read_text()).body
        if isinstance(row, ast.AnnAssign)
        and row.target.id in ("CONNECTING_TCP_VECTORS", "CONNECT_POLL_VECTORS")
    }
    with (EVIDENCE / "vectors.tsv").open() as fp:
        outputs = {row["vector"]: row["observed"] for row in csv.DictReader(fp, delimiter="\t")}
    assert len(outputs) == 36
    yield "use hyper::client::HttpConnector; use std::net::SocketAddr;"
    for name, uri, overrides in fixtures["CONNECTING_TCP_VECTORS"]:
        observed = outputs.pop(name)
        if observed.startswith("panic:"):
            yield '#[should_panic(expected="two matching urls")]'
        yield f"#[test] fn {name}() {{ let mut c = HttpConnector::new();"
        if overrides is not None:
            yield "let mut map = std::collections::BTreeMap::new();"
            for key, value in overrides:
                yield f"map.insert({json.dumps(key, ensure_ascii=False)}.to_owned(),{address(value)});"
            yield "c.set_url_to_socket_addr(map);"
        yield f"let result = c.inspect({json.dumps(uri, ensure_ascii=False)});"
        if observed.startswith("ok:"):
            value = observed[3:]
            yield f'assert_eq!(result,{option(None if value == "None" else value)});'
        else:
            assert observed == "panic:0x44be0e:0x645a110"
            yield 'panic!("missing conflict: {:?}",result);'
        yield "}"
    for name, selected, rows, oom in fixtures["CONNECT_POLL_VECTORS"]:
        observed = outputs.pop(name)
        if oom or None in rows:
            print("Excluded malformed or OOM control:", name, flush=True)
            continue
        items = observed.split("items=[")[1].removesuffix("]")
        expected = vector(items.split(",") if items else [])
        yield f"#[test] fn {name}() {{ let c = HttpConnector::new();"
        yield f"assert_eq!(c.attempts({vector(rows)}, {option(selected)}),{expected}); }}"
    assert not outputs
    yield """
    #[test] fn budgets_and_override() {
        let mut c = HttpConnector::new();
        c.set_connect_timeout(Some(std::time::Duration::from_secs(6)));
        let chosen = "[2001:db8::52]:8123".parse().unwrap();
        c.set_url_to_socket_addr([("example".to_string(), chosen)].into());
        c.dual_stack(chosen);
    }
    #[test] #[should_panic(expected="divide by zero")]
    fn empty_family_with_timeout() {
        let mut c = HttpConnector::new();
        c.set_connect_timeout(Some(std::time::Duration::from_secs(6)));
        c.inspect("http://example.invalid/");
    }
    """


def main():
    work = Path(os.environ["CARGO_TARGET_DIR"]).resolve()
    work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        dest = Path(tmp) / "hyper"
        shutil.copytree(ROOT / "src/hyper-fork", dest, ignore=shutil.ignore_patterns("target"))
        # A distinct package identity prevents Cargo reusing a cached, uninstrumented rlib.
        for name in ("Cargo.toml", "Cargo.lock"):
            manifest = dest / name
            text = manifest.read_text().replace('name = "hyper"', 'name = "inspected-hyper"', 1)
            manifest.write_text(text.replace('[lib]', '[lib]\nname = "hyper"'))
        file = dest / "src/client/connect/http.rs"
        source = file.read_text()
        start = source.index("    // TODO(eliza): if Tokio's")
        end = source.index("\n}\n\nimpl ConnectingTcp<'_>", start)
        assert source[:start].endswith("ConnectError>>, ConnectError> {\n")
        assert "socket.connect(*addr)" in source[start:end]
        file.write_text(source[:start] + """
    TRIES.with(|v| v.borrow_mut().push(*addr));
    Ok(std::future::ready(Err(ConnectError::new(
        "offline attempt", io::Error::other("no sockets")
    ))))""" + source[end:] + (HERE / "private.rs").read_text())
        (dest / "tests/vectors.rs").write_text("#![allow(unused_mut)]\n" + "\n".join(cases()))
        subprocess.run(["cargo", "+1.95.0", "test", "--locked", "--offline",
                        "--features", "full", "--manifest-path", str(dest / "Cargo.toml"),
                        "--test", "vectors", "--", "--test-threads=1"], check=True)


if __name__ == "__main__":
    main()
