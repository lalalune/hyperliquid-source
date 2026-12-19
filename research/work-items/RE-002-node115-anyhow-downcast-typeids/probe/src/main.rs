use std::any::TypeId;
fn p<T: std::any::Any>(n: &str) { let t: [u8; 16] = unsafe { std::mem::transmute(TypeId::of::<T>()) }; let s: String = t.iter().map(|b| format!("{:02x}", b)).collect(); let _ = n; println!("{} {}", s, std::any::type_name::<T>()); }
fn main() {
    p::<std::io::Error>("std::io::Error");
    p::<std::time::SystemTimeError>("SystemTimeError");
    p::<core::str::Utf8Error>("Utf8Error");
    p::<core::num::ParseFloatError>("ParseFloatError");
    p::<std::net::AddrParseError>("AddrParseError");
    p::<&str>("&str");
    p::<std::env::VarError>("VarError");
    p::<std::ffi::NulError>("NulError");
    p::<std::sync::mpsc::RecvError>("mpsc::RecvError");
    p::<std::sync::mpsc::TryRecvError>("mpsc::TryRecvError");
    p::<std::time::TryFromFloatSecsError>("TryFromFloatSecsError");
    p::<Box<dyn std::error::Error + Send + Sync>>("Box<dyn Error+Send+Sync>");
    p::<core::char::ParseCharError>("ParseCharError");
    p::<core::num::TryFromIntError>("TryFromIntError");
    p::<core::fmt::Error>("fmt::Error");
    p::<core::num::ParseIntError>("ParseIntError");
    p::<String>("String");
    p::<std::string::FromUtf8Error>("FromUtf8Error");
    p::<std::array::TryFromSliceError>("TryFromSliceError");
    p::<std::io::ErrorKind>("io::ErrorKind");
    p::<std::thread::AccessError>("thread::AccessError");
    p::<std::path::StripPrefixError>("StripPrefixError");
}
