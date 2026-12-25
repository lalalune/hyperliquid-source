//! Uses the public API of the compared crates so that their functions stay in the link.
//! The program is only compiled and parsed, never run.
use std::hint::black_box;

fn cli(a: &str) {
    use clap::{App, Arg, ArgGroup, SubCommand};
    let mut app = App::new("x")
        .version("1")
        .author("a")
        .about("b")
        .arg(Arg::with_name("a").short("a").long("aa").takes_value(true).multiple(true).conflicts_with("b").requires("c").help("h"))
        .arg(Arg::with_name("b").short("b").long("bb").takes_value(true).possible_values(&["x", "y"]).env("B"))
        .arg(Arg::with_name("c").long("cc").default_value("1").validator(|s| s.parse::<u8>().map(|_| ()).map_err(|e| e.to_string())))
        .group(ArgGroup::with_name("g").args(&["a", "b"]))
        .subcommand(SubCommand::with_name("run").arg(Arg::with_name("d").required(true).index(1)));
    let mut out = Vec::new();
    println!("{:?} {:?}", app.write_help(&mut out), app.write_long_help(&mut out));
    match app.get_matches_from_safe([a, a]) {
        Ok(m) => println!("{:?} {:?} {:?}", m.value_of("a"), m.values_of("a").map(|v| v.count()), m.subcommand()),
        Err(e) => e.exit(),
    }
}

fn system() {
    use sysinfo::{CpuExt, DiskExt, NetworkExt, ProcessExt, System, SystemExt};
    let mut s = System::new_all();
    s.refresh_all();
    println!("{:?} {:?}", s, s.global_cpu_info().cpu_usage());
    s.processes().values().for_each(|p| println!("{:?} {} {:?}", p.name(), p.memory(), p.exe()));
    s.disks().iter().for_each(|d| println!("{:?} {}", d.name(), d.available_space()));
    s.networks().into_iter().for_each(|(n, d)| println!("{n} {}", d.received()));
    println!("{:?} {:?} {:?} {:?}", s.host_name(), s.kernel_version(), s.load_average(), s.users().len());
}

fn keys(a: &[u8]) {
    use k256::ecdsa::{signature::hazmat::PrehashSigner, RecoveryId, Signature, SigningKey, VerifyingKey};
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    let Ok(k) = SigningKey::from_slice(a) else { return };
    let r: Result<(Signature, RecoveryId), _> = k.sign_prehash_recoverable(a);
    if let Ok((s, i)) = r {
        println!("{:?} {:?} {:?}", s.to_bytes(), i, VerifyingKey::recover_from_prehash(a, &s, i));
    }
    let t: Result<Signature, _> = k.sign_prehash(a);
    println!("{:?} {:?}", t, k.verifying_key().to_encoded_point(false));
    println!("{:?} {:?}", k256::PublicKey::from_sec1_bytes(a).map(|p| p.to_encoded_point(true)), VerifyingKey::from_sec1_bytes(a));
}

fn logs(a: &str) {
    #[cfg(feature = "log4rs_config")]
    println!("{:?}", (log4rs::init_file(a, Default::default()).is_ok(), serde_json::from_str::<log4rs::config::RawConfig>(a).is_ok()));
    use log4rs::{append::{console::ConsoleAppender, rolling_file::{policy::compound::{roll::fixed_window::FixedWindowRoller, trigger::size::SizeTrigger, CompoundPolicy}, RollingFileAppender}}, config::{Appender, Config, Root}, encode::pattern::PatternEncoder};
    let e = || Box::new(PatternEncoder::new(a));
    let p = CompoundPolicy::new(Box::new(SizeTrigger::new(9)), Box::new(FixedWindowRoller::builder().build(a, 3).unwrap()));
    let f = RollingFileAppender::builder().encoder(e()).build(a, Box::new(p)).unwrap();
    let c = Config::builder()
        .appender(Appender::builder().build("f", Box::new(f)))
        .appender(Appender::builder().build("c", Box::new(ConsoleAppender::builder().encoder(e()).build())))
        .build(Root::builder().appender("f").appender("c").build(log::LevelFilter::Info));
    println!("{:?}", log4rs::init_config(c.unwrap()).is_ok());
    log::info!("{a}");
}

fn hashes(a: &[u8]) {
    let (mut h, mut o) = (blake3::Hasher::new(), [0u8; 99]);
    h.update(a).finalize_xof().fill(&mut o);
    println!("{:?} {:?} {o:?}", h.finalize(), blake3::hash(a));
}

fn pool(a: &str) {
    let p = rayon_core::ThreadPoolBuilder::new().num_threads(a.len()).build().unwrap();
    println!("{:?}", p.install(|| rayon_core::join(|| a.len(), || rayon_core::current_num_threads())));
    let g = crossbeam_epoch::pin();
    let x = crossbeam_epoch::Atomic::new(a.to_string());
    unsafe { g.defer_destroy(x.load(std::sync::atomic::Ordering::SeqCst, &g)) };
    g.flush();
}

async fn http2(a: String) -> Result<(), Box<dyn std::error::Error>> {
    let (mut c, conn) = h2::client::handshake(tokio::net::TcpStream::connect(&a).await?).await?;
    tokio::spawn(conn);
    let (r, mut s) = c.send_request(http::Request::get(&a).body(())?, false)?;
    s.reserve_capacity(9);
    s.send_data(bytes::Bytes::from(a.clone()), true)?;
    let mut b = r.await?.into_body();
    while let Some(d) = b.data().await {
        println!("{:?}", d?);
    }
    println!("{:?}", b.trailers().await?);
    let l = tokio::net::TcpListener::bind(&a).await?;
    let mut v = h2::server::handshake(l.accept().await?.0).await?;
    while let Some(q) = v.accept().await {
        let (q, mut s) = q?;
        println!("{q:?}");
        s.send_response(http::Response::new(()), false)?.send_data(bytes::Bytes::from(a.clone()), true)?;
    }
    Ok(())
}

fn main() {
    let a = std::env::args().nth(1).unwrap_or_default();
    cli(&a);
    system();
    keys(a.as_bytes());
    logs(&a);
    hashes(a.as_bytes());
    pool(&a);
    let r = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    println!("{:?}", black_box(r.block_on(http2(a)).is_ok()));
}
