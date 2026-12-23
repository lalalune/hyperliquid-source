use std::hint::black_box;
use std::time::Duration;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
async fn ex_chans<T: Clone + Send + Sync + 'static>(v: T) {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<T>(16);
    let _ = tx.send(v.clone()).await;
    let _ = tx.try_send(v.clone());
    let _ = black_box(rx.recv().await);
    let _ = black_box(rx.try_recv());

    let (utx, mut urx) = tokio::sync::mpsc::unbounded_channel::<T>();
    let _ = utx.send(v.clone());
    let _ = black_box(urx.recv().await);

    let (otx, orx) = tokio::sync::oneshot::channel::<T>();
    let _ = otx.send(v.clone());
    let _ = black_box(orx.await);

    let (btx, mut brx) = tokio::sync::broadcast::channel::<T>(16);
    let _ = btx.send(v.clone());
    let _ = black_box(brx.recv().await);

    let (wtx, mut wrx) = tokio::sync::watch::channel(v.clone());
    let _ = wtx.send(v);
    let _ = black_box(wrx.changed().await);
}

async fn ex_tokio_tower_io() {
    ex_chans(()).await;
    ex_chans(true).await;
    ex_chans(1u32).await;
    ex_chans(1u64).await;
    ex_chans([1u8; 32]).await;
    ex_chans([1u8; 20]).await;
    ex_chans(String::from("msg")).await;
    ex_chans(vec![1u8; 16]).await;
    ex_chans(bytes::Bytes::from_static(b"b")).await;
    ex_chans((1u64, vec![1u8; 8])).await;
    ex_chans((String::from("k"), vec![1u8; 8])).await;
    ex_chans(Result::<Vec<u8>, String>::Ok(vec![1u8; 4])).await;
    ex_chans(Result::<(), String>::Ok(())).await;
    ex_chans(serde_json::json!({"ok": true})).await;

    // tower 0.4.13 layers
    use tower::{Service, ServiceBuilder, ServiceExt};
    let mut svc = ServiceBuilder::new()
        .load_shed()
        .concurrency_limit(8)
        .rate_limit(100, Duration::from_secs(1))
        .timeout(Duration::from_secs(5))
        .buffer(16)
        .service_fn(|req: String| async move { Ok::<_, std::io::Error>(req.len()) });
    if let Ok(ready) = svc.ready().await {
        let _ = black_box(ready.call("hi".into()).await);
    }

    if black_box(false) {
        if let Ok(mut s) = tokio::net::TcpStream::connect("127.0.0.1:80").await {
            use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
            let _ = s.set_nodelay(true);
            let _ = black_box((s.peer_addr(), s.local_addr(), s.readable().await, s.writable().await));
            let mut b = [0u8; 32];
            let _ = s.read_exact(&mut b).await;
            let _ = s.write_all(&b).await;
            let (r, w) = s.into_split();
            let mut br = tokio::io::BufReader::new(r);
            let mut bw = tokio::io::BufWriter::new(w);
            let mut line = String::new();
            let _ = br.read_line(&mut line).await;
            let _ = bw.write_all(line.as_bytes()).await;
            let _ = bw.flush().await;
            let mut r2 = br.into_inner();
            let mut w2 = bw.into_inner();
            let _ = tokio::io::copy(&mut r2, &mut w2).await;
        }
        if let (Ok(mut s1), Ok(mut s2)) = (
            tokio::net::TcpStream::connect("127.0.0.1:80").await,
            tokio::net::TcpStream::connect("127.0.0.1:81").await,
        ) {
            let _ = tokio::io::copy_bidirectional(&mut s1, &mut s2).await;
        }
    }
}

fn ex_openssl_clap_log4rs_rayon() {
    // openssl 0.10.73
    if let Ok(b) = openssl::ssl::SslConnector::builder(openssl::ssl::SslMethod::tls()) {
        let conn = b.build();
        let _ = black_box(conn.configure());
    }
    if let Ok(b) = openssl::ssl::SslAcceptor::mozilla_intermediate(openssl::ssl::SslMethod::tls()) {
        let _ = black_box(b.build());
    }
    let _ = black_box(openssl::hash::hash(openssl::hash::MessageDigest::sha256(), b"hl"));
    let _ = black_box(openssl::x509::X509::from_pem(b""));
    let _ = black_box(openssl::pkey::PKey::private_key_from_pem(b""));

    // clap 2.34.0 (default-features = false) extra codepaths
    let app = clap::App::new("hl-node")
        .version("0.1")
        .arg(clap::Arg::with_name("chain").long("chain").takes_value(true).possible_values(&["Mainnet", "Testnet"]))
        .arg(clap::Arg::with_name("flag").short("f").multiple(true))
        .group(clap::ArgGroup::with_name("grp").args(&["chain", "flag"]))
        .subcommand(clap::SubCommand::with_name("run-non-validator").arg(clap::Arg::with_name("replica").long("replica-cmds-style").takes_value(true)));
    let mut help = Vec::new();
    let _ = app.write_help(&mut help);
    let _ = app.write_version(&mut help);
    let _ = black_box(app.get_matches_from_safe(["hl-node", "--chain", "Mainnet", "run-non-validator"]));
    black_box(help);

    // log4rs 1.3.0 (default-features = false)
    let enc = Box::new(log4rs::encode::pattern::PatternEncoder::new("{d(%Y-%m-%d %H:%M:%S)} {l} {t} - {m}{n}"));
    let ca = log4rs::append::console::ConsoleAppender::builder().encoder(enc).build();
    let roller = log4rs::append::rolling_file::policy::compound::roll::fixed_window::FixedWindowRoller::builder().build("/tmp/w7.{}.log", 3);
    let del = log4rs::append::rolling_file::policy::compound::roll::delete::DeleteRoller::new();
    let trig = log4rs::append::rolling_file::policy::compound::trigger::size::SizeTrigger::new(1 << 20);
    let pol = log4rs::append::rolling_file::policy::compound::CompoundPolicy::new(Box::new(trig), Box::new(del));
    let _ = black_box((ca, roller, pol));

    // rayon 1.10.0 + rayon-core 1.12.1 + crossbeam-deque 0.8.5
    use rayon::prelude::*;
    let pool = rayon::ThreadPoolBuilder::new().num_threads(2).build().unwrap();
    pool.install(|| {
        let mut a: Vec<u64> = (0..512).rev().collect();
        a.par_sort();
        a.par_sort_unstable();
        let mut b: Vec<[u8; 32]> = (0..128u8).rev().map(|i| [i; 32]).collect();
        b.par_sort();
        let mut c: Vec<String> = (0..128).rev().map(|i| format!("s{}", i)).collect();
        c.par_sort();
        let sum: u64 = a.par_chunks(16).map(|ch| ch.iter().sum::<u64>()).sum();
        rayon::scope(|s| {
            s.spawn(|_| { black_box(sum); });
        });
        let bc: Vec<usize> = rayon::broadcast(|ctx| ctx.index());
        black_box((a, b, c, bc));
    });
}

fn main() {
    ex_openssl_clap_log4rs_rayon();
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    rt.block_on(ex_tokio_tower_io());
}
