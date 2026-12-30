"""Stage a source-only Listener::bind diagnostic; never execute a produced object."""
from pathlib import Path
import shutil


def edit(text, old, new):
    if text.count(old) != 1:
        raise ValueError("source anchor: " + old)
    return text.replace(old, new)


def specialize(root):
    """Root is a disposable copy. Keep the integrated TCP sources untouched."""
    probe = root / "research/work-items/RE-012-node115-listen-bind"
    tcp = root / "src/net-utils/src/tcp"
    tokio = root / "src/net-utils/vendor/tokio-1.53.1/src/net/tcp/listener.rs"
    sig = "        fn bind_addr(addr: SocketAddr) -> io::Result<TcpListener> {"
    tokio.write_text(edit(tokio.read_text(encoding="utf-8"), sig, "        #[inline]\n        #[unsafe(no_mangle)]\n" + sig), encoding="utf-8")
    with (probe / "Cargo.toml").open("a") as f:
        f.write('tokio = {path="../../../src/net-utils/vendor/tokio-1.53.1"}\n')
    main = probe / "src/main.rs"
    main.write_text(edit(main.read_text(encoding="utf-8"), "Listener::bind(port.listen_address())",
                         "Listener::bind_wildcard(move |ip| std::net::SocketAddr::from((ip, port.port())))"), encoding="utf-8")
    incoming = tcp / "incoming.rs"
    start = "impl Listener {"
    incoming.write_text(edit(incoming.read_text(encoding="utf-8"), start, start + """
    pub async fn bind_wildcard(port: impl FnOnce(std::net::Ipv4Addr) -> SocketAddr) -> Self {
        let ip = std::net::Ipv4Addr::UNSPECIFIED;
        let address = port(ip);
        let bound = listener::AsyncSleepRetry::bind(|| Self::bind_once(address))
            .forever()
            .await;
        debug_assert_eq!(address.ip(), ip);
        bound
    }
"""), encoding="utf-8")
    retry = tcp / "listener.rs"
    text = edit(retry.read_text(encoding="utf-8"), "    seconds: f64,", "    _descriptor_word: u64,\n    seconds: f64,")
    text = edit(text, "            seconds: 2.0,", "            _descriptor_word: 11,\n            seconds: 2.0,")
    text = edit(text, "        Err(exhausted(&last.unwrap_or_default(), attempts))", """        use node115_base::limited_display::LimitedDisplay;
        let message = format!(
            "{} @@ [n_retries: {:?}]",
            LimitedDisplay(format_args!(
                "async_sleep_retry retries exhausted: {}", last.unwrap_or_default()
            )),
            LimitedDisplay(&attempts)
        );
        Err(Error::msg(message))""")
    retry.write_text(text, encoding="utf-8")


def extract(out, uc):
    """Find the full bind_wildcard function, with its unplaced rel32 fields."""
    matches = []
    for path in sorted((Path(out) / "release/deps").glob("listen_bind-*.rcgu.o")):
        obj = uc.Object(path.read_bytes())
        for names, sec, pos, size in obj.functions():
            if not any("8Listener13bind_wildcard28_" in s and s.startswith("_ZN") for s in names):
                continue
            raw = obj.body(sec, pos, size)[0]
            fields = []
            for at, (kind, symbol, addend) in sorted(obj.relocations(sec).items()):
                if pos <= at < pos + size:
                    fields.append([at - pos, kind, addend])
            matches.append((raw, fields, obj.frame(sec, pos)["sites"]))
    if len(matches) != 1:
        raise ValueError(f"expected one diagnostic poll, got {len(matches)}")
    return matches[0]


def use_consumers(root, packet):
    main = root / "research/work-items/RE-012-node115-listen-bind/src/main.rs"
    text = main.read_text(encoding="utf-8")
    main.write_text(text[:text.index("fn roots")] + (packet / "roots.rs").read_text(encoding="utf-8")
                    + text[text.index("\nfn bind("):], encoding="utf-8")
