use std::any::TypeId;
macro_rules! t { ($($x:ty),* $(,)?) => { $( let v: [u8;16] = unsafe { std::mem::transmute(TypeId::of::<$x>()) }; print!("{}\t", v.iter().map(|b| format!("{:02x}", b)).collect::<String>()); println!("{}\t{}\t{}", std::mem::size_of::<$x>(), std::mem::align_of::<$x>(), stringify!($x)); )* } }
fn main() { t!(String, &str, &String, Box<str>, Vec<u8>, &[u8], (), bool, u8, u16, u32, u64, u128, usize, i32, i64, i128, f64, char,
 std::io::Error, std::io::ErrorKind, std::fmt::Error, std::num::ParseIntError, std::num::ParseFloatError, std::num::TryFromIntError, std::num::IntErrorKind,
 std::str::Utf8Error, std::string::FromUtf8Error, std::string::FromUtf16Error, std::string::ParseError, std::convert::Infallible, std::char::CharTryFromError, std::char::TryFromCharError, std::str::ParseBoolError,
 std::net::AddrParseError, std::env::VarError, std::env::JoinPathsError, std::time::SystemTimeError, std::time::TryFromFloatSecsError,
 std::sync::mpsc::RecvError, std::sync::mpsc::TryRecvError, std::sync::mpsc::RecvTimeoutError, std::thread::AccessError, std::cell::BorrowError, std::cell::BorrowMutError,
 std::array::TryFromSliceError, std::alloc::LayoutError, std::collections::TryReserveError, std::ffi::NulError, std::ffi::FromBytesWithNulError, std::ffi::FromBytesUntilNulError, std::ffi::IntoStringError, std::path::StripPrefixError,
 std::time::Instant, std::time::Duration, std::time::SystemTime, std::net::SocketAddr, std::net::IpAddr, std::net::Ipv4Addr, std::net::Ipv6Addr, std::net::SocketAddrV4, std::net::SocketAddrV6,
 Box<dyn std::error::Error + Send + Sync>, Box<dyn std::error::Error>, Box<dyn std::any::Any + Send>, std::sync::Arc<str>, std::sync::Arc<String>, Vec<String>, Vec<u32>, Vec<u64>, Option<String>, std::collections::HashMap<String,String>, std::backtrace::Backtrace, std::process::ExitStatus, std::slice::GetDisjointMutError,
 [u8;20], [u8;32], std::fs::File, std::io::Stderr, std::io::Stdout); }
