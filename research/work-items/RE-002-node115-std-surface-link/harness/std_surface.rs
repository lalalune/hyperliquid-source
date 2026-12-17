use std::hint::black_box as bb;
use std::process::{Command, Stdio};

#[inline(never)]
fn processes() {
    let mut c = Command::new(std::env::args().next().unwrap());
    c.arg("x").env("a", "b").current_dir("/").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    if let Ok(mut child) = c.spawn() {
        println!("{:?}", child);
        println!("{:?}", child.stdin);
        let _ = child.kill();
        println!("{:?}", child.try_wait());
        println!("{:?}", child.wait());
        let r = child.wait_with_output();
        println!("{:?}", r);
    }
    let o = c.output().unwrap();
    println!("{:?} {:#?}", o, o.status);
    println!("{:?}", c.status().map(|s| s.code()));
}

#[inline(never)]
fn environment() {
    for k in std::env::args() {
        unsafe { std::env::set_var(&k, &k); }
        unsafe { std::env::set_var("NAME", "1"); }
        println!("{:?} {:?}", std::env::var(&k), std::env::var_os(&k));
    }
}

#[inline(never)]
fn unwinding() {
    let r = std::panic::catch_unwind(|| { bb(1); panic!("text"); });
    if let Err(e) = r { std::panic::resume_unwind(e); }
}

#[inline(never)]
fn files() -> std::io::Result<()> {
    use std::io::{Read, Seek, Write, BufRead};
    let mut f = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open("p")?;
    println!("{:?} {:?}", f, f.metadata()?);
    let mut s = String::new();
    f.read_to_string(&mut s)?; f.write_all(b"x")?; f.seek(std::io::SeekFrom::End(0))?; f.sync_all()?; f.sync_data()?; f.set_len(3)?;
    for l in std::io::BufReader::new(&f).lines() { println!("{}", l?); }
    for e in std::fs::read_dir(".")? { let e = e?; println!("{:?} {:?} {:?}", e, e.file_type()?, e.metadata()?.modified()?); }
    std::fs::create_dir_all("a/b")?; std::fs::rename("a", "c")?; std::fs::remove_dir_all("c")?; std::fs::remove_file("p")?;
    std::fs::copy("p", "q")?; std::fs::hard_link("p", "q")?; std::os::unix::fs::symlink("p", "q")?;
    println!("{:?} {:?}", std::fs::canonicalize("p")?, std::fs::read_link("p")?);
    println!("{:?}", std::fs::read("p")?); std::fs::write("p", "q")?;
    std::io::stdout().flush()?; std::io::stdin().read_line(&mut s)?;
    Ok(())
}

#[inline(never)]
fn network() -> std::io::Result<()> {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("0.0.0.0:0")?; l.set_nonblocking(true)?;
    println!("{:?} {:?}", l, l.local_addr()?);
    let (mut s, a) = l.accept()?; println!("{:?} {:?}", s, a);
    s.set_nodelay(true)?; s.write_all(b"a")?; let _ = s.read(&mut [0; 4])?; s.shutdown(std::net::Shutdown::Both)?;
    let mut t = std::net::TcpStream::connect(("localhost", 1))?; t.set_read_timeout(None)?; let _ = t.write(b"a")?;
    let u = std::net::UdpSocket::bind("0.0.0.0:0")?; u.send_to(b"a", a)?; println!("{:?} {:?}", u, u.recv_from(&mut [0; 4])?);
    let (mut x, y) = std::os::unix::net::UnixStream::pair()?; x.write_all(b"a")?; println!("{:?} {:?}", x, y.peer_addr()?);
    Ok(())
}

#[inline(never)]
fn threads() {
    let h = std::thread::Builder::new().name("n".into()).spawn(|| std::thread::sleep(std::time::Duration::from_millis(1))).unwrap();
    println!("{:?}", h.thread()); let _ = h.join(); println!("{:?}", std::thread::available_parallelism());
    std::thread::park_timeout(std::time::Duration::from_secs(1)); std::thread::current().unpark();
    std::thread::scope(|s| { s.spawn(|| bb(3)); });
    let (m, c) = (std::sync::Mutex::new(1u8), std::sync::Condvar::new());
    let g = m.lock().unwrap(); let _ = c.wait_timeout(g, std::time::Duration::from_secs(1)).map(|x| x.1.timed_out());
    let r = std::sync::RwLock::new(2u8); *r.write().unwrap() = *m.lock().unwrap(); println!("{:?} {:?}", r, m);
    std::sync::Once::new().call_once(|| println!("{:?}", std::time::SystemTime::now()));
    println!("{:?}", std::time::Instant::now()); println!("{}", std::backtrace::Backtrace::force_capture()); println!("{:?}", std::backtrace::Backtrace::capture());
    std::panic::set_hook(Box::new(|i| println!("{}", i))); let _ = std::panic::take_hook();
}

pub fn run_all() { processes(); environment(); let _ = files(); let _ = network(); threads(); unwinding(); }
