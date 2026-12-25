//! Uses the public API of the compared crates so that their functions stay in the link.
//! The program is only compiled and parsed, never run. dates, urls, pool and io are those of
//! RE-002-i11391-dependency-unit-order; `more` holds the crates added here.
use std::{hint::black_box, str::FromStr, time::Duration};

fn dates(a: &str) {
    use chrono::{DateTime, Datelike, Local, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
    println!("{:?} {:?}", DateTime::parse_from_rfc3339(a), DateTime::parse_from_rfc2822(a));
    println!("{:?} {:?} {:?}", NaiveDateTime::parse_from_str(a, a), NaiveDate::from_str(a), NaiveTime::from_str(a));
    println!("{} {:?} {} {}", Utc::now(), Local::now(), Local::now().format(a), Utc::now().to_rfc3339());
    println!("{:?} {:?}", Local.timestamp_opt(a.len() as i64, 0), Utc::now().with_month(a.len() as u32));
    println!("{:?} {:?}", serde_json::from_str::<DateTime<Utc>>(a), serde_json::to_string(&Utc::now()));
    println!("{:?} {:?}", serde_json::from_str::<NaiveDateTime>(a), DateTime::<Utc>::from_str(a));
}

fn values(a: &str) {
    use rust_decimal::{prelude::*, Decimal};
    let (x, y) = (Decimal::from_str_exact(a).unwrap_or_default(), Decimal::from_f64(a.len() as f64).unwrap_or_default());
    println!("{} {:?} {} {} {} {} {:?}", x, y, x + y, x - y, x * y, x / y, x.cmp(&y));
    println!("{} {:?} {} {:?}", x.fract(), x.to_f64(), x.round_dp(a.len() as u32), Decimal::from_scientific(a));
    println!("{:?}", x.normalize().to_i64());
    #[cfg(feature = "decimal_serde")]
    println!("{:?}", serde_json::from_str::<Decimal>(a));
    let v: Result<serde_json::Value, _> = serde_json::from_str(a);
    println!("{:?} {:?}", v, v.as_ref().map(|v| (v.to_string(), serde_json::to_string_pretty(v).ok())));
    #[cfg(feature = "raw_value")]
    println!("{:?}", serde_json::from_slice::<Box<serde_json::value::RawValue>>(a.as_bytes()));
    println!("{:?}", serde_json::from_str::<std::collections::HashMap<String, Vec<f64>>>(a));
    println!("{:?} {:?}", http::Uri::from_str(a), http::Method::from_bytes(a.as_bytes()));
    println!("{:?} {:?}", http::HeaderName::from_bytes(a.as_bytes()), http::HeaderValue::from_str(a));
    let r = http::Request::builder().uri(a).header(a, a).version(http::Version::HTTP_2).body(());
    println!("{:?}", r.map(|r| (r.uri().port().map(|p| p.as_u16()), r.uri().host().map(str::to_owned), r.headers().get(a).cloned(), r.into_parts().0)));
    println!("{:?} {:?}", http::StatusCode::from_bytes(a.as_bytes()).map(|s| s.to_string()), http::uri::Authority::from_str(a));
    let mut b = bytes::BytesMut::from(a);
    b.extend_from_slice(a.as_bytes());
    let c = b.split_to(a.len()).freeze();
    println!("{:?} {:?} {:?}", c.slice(1..), c.clone(), b);
}

fn urls(a: &str) {
    use url::Url;
    let Ok(mut u) = Url::parse(a) else { return };
    println!("{u} {u:?} {:?} {:?} {:?}", u.join(a), u.origin(), u.host());
    println!("{:?} {:?} {:?}", u.host_str(), u.port_or_known_default(), u.socket_addrs(|| None));
    println!("{:?} {:?} {:?}", u.set_host(Some(a)), u.set_port(Some(a.len() as u16)), u.set_scheme(a));
    println!("{:?} {:?} {:?}", u.set_username(a), u.set_password(Some(a)), u.set_ip_host([1, 2, 3, 4].into()));
    u.set_path(a);
    u.set_query(Some(a));
    u.set_fragment(Some(a));
    u.query_pairs_mut().append_pair(a, a);
    if let Ok(mut p) = u.path_segments_mut() {
        p.push(a).pop();
    }
    println!("{:?} {:?} {:?}", u.path_segments().map(|p| p.count()), u.to_file_path(), Url::from_file_path(a));
    println!("{:?} {:?} {:?}", u.make_relative(&u), url::Host::parse(a), u.origin().ascii_serialization());
    println!("{:?} {:?}", u.query_pairs().count(), u.domain());
}

fn pool(a: &str) {
    let p = rayon_core::ThreadPoolBuilder::new().num_threads(a.len()).thread_name(|i| i.to_string()).build().unwrap();
    println!("{:?} {:?}", p, p.install(|| rayon_core::join(|| a.len(), || rayon_core::current_num_threads())));
    p.scope(|s| s.spawn(|_| println!("{a}")));
    p.spawn(|| {});
    let m = parking_lot::Mutex::new(0u8);
    let (c, w) = (parking_lot::Condvar::new(), parking_lot::RwLock::new(0u8));
    c.wait_for(&mut m.lock(), Duration::from_secs(1));
    c.notify_all();
    *w.write() += *w.read();
    println!("{:?} {:?}", w.try_write_for(Duration::from_secs(1)), m.try_lock());
}

fn more(a: &str) {
    use rand_chacha::rand_core::{RngCore, SeedableRng};
    use sha2::Digest;
    let b = a.as_bytes();
    println!("{:?} {:?} {:?}", memchr::memchr(1, b), memchr::memrchr(1, b), memchr::memchr2(1, 2, b));
    println!("{:?} {:?}", memchr::memchr_iter(1, b).count(), memchr::memrchr2(1, 2, b));
    println!("{:?} {:?}", memchr::memchr3(1, 2, 3, b), memchr::memmem::find(b, b));
    let mut o = [0u8; 99];
    println!("{:?} {:?}", sha2::Sha256::digest(b), sha2::Sha512::digest(b));
    let mut r = rand_chacha::ChaCha20Rng::seed_from_u64(b.len() as u64);
    let mut q = rand_chacha::ChaCha8Rng::from_seed([b.len() as u8; 32]);
    let mut p = rand_chacha::ChaCha12Rng::from_seed([b.len() as u8; 32]);
    r.fill_bytes(&mut o);
    println!("{} {} {} {} {o:?}", r.next_u32(), r.next_u64(), q.next_u64(), p.next_u32());
}

async fn io(a: String) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind(&a).await?;
    let mut c = tokio::net::TcpStream::connect(&a).await?;
    let (s, r) = tokio::sync::oneshot::channel::<u32>();
    let (t, mut q) = tokio::sync::mpsc::channel::<String>(4);
    let n = std::sync::Arc::new(tokio::sync::Notify::new());
    let m = std::sync::Arc::new(tokio::sync::Mutex::new(0u64));
    let (n2, m2) = (n.clone(), m.clone());
    let h = tokio::spawn(async move {
        *m2.lock().await += 1;
        n2.notify_waiters();
        let _ = s.send(1);
        let _ = t.send(String::new()).await;
        let (mut p, _) = l.accept().await?;
        let mut b = vec![0; 9];
        p.read_exact(&mut b).await?;
        std::io::Result::Ok(b)
    });
    c.write_all(a.as_bytes()).await?;
    let mut i = tokio::time::interval(Duration::from_secs(1));
    tokio::select! {
        _ = i.tick() => {}
        _ = n.notified() => {}
        x = q.recv() => println!("{x:?}"),
        _ = tokio::signal::ctrl_c() => {}
    }
    println!("{:?} {:?}", r.await, tokio::time::timeout(Duration::from_secs(1), h).await);
    println!("{:?}", tokio::task::spawn_blocking(move || a.len()).await);
    println!("{:?}", tokio::fs::read("x").await);
    tokio::time::sleep(Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    Ok(())
}

fn main() {
    let a = std::env::args().nth(1).unwrap_or_default();
    dates(&a);
    values(&a);
    urls(&a);
    pool(&a);
    more(&a);
    let r = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    println!("{:?}", r.block_on(io(a.clone())));
    r.shutdown_timeout(Duration::from_secs(1));
    let r = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    println!("{:?}", black_box(r.block_on(io(a))));
}
