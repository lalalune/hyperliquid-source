// MIT. These references keep the library sections live for an ET_REL
// experiment. This probe is never linked or run.
use std::fmt::{Debug, Display};
use std::hint::black_box;
use std::process::Command;

#[global_allocator]
static ALLOCATOR: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn main() {
    black_box(Command::new::<String> as fn(_) -> _);
    black_box(Command::arg::<String> as fn(&mut Command, String) -> &mut Command);
    black_box(Command::spawn as fn(&mut Command) -> _);
    black_box(std::env::args_os as fn() -> _);
    black_box(std::process::Child::wait as fn(&mut _) -> _);
    black_box(std::process::Child::try_wait as fn(&mut _) -> _);
    black_box(std::process::Child::wait_with_output as fn(_) -> _);
    black_box(<anyhow::Error as Display>::fmt as fn(&_, &mut _) -> _);
    black_box(anyhow::Error::chain as fn(&anyhow::Error) -> anyhow::Chain<'_>);
    black_box(<str as std::net::ToSocketAddrs>::to_socket_addrs as fn(&str) -> _);
    black_box(std::thread::spawn::<fn(), ()> as fn(fn()) -> _);
    black_box(<std::backtrace::Backtrace as Display>::fmt as fn(&_, &mut _) -> _);
    black_box(Command::output as fn(&mut Command) -> _);
    black_box(Command::status as fn(&mut Command) -> _);
    black_box(std::backtrace::Backtrace::force_capture as fn() -> _);
    black_box(std::fs::OpenOptions::open::<String> as fn(&_, _) -> _);
    black_box(std::fs::File::open::<String> as fn(_) -> _);
    black_box(std::fs::read::<String> as fn(_) -> _);
    black_box(std::fs::read_to_string::<String> as fn(_) -> _);
    black_box(std::fs::metadata::<String> as fn(_) -> _);
    black_box(std::fs::remove_file::<String> as fn(_) -> _);
    black_box(std::fs::remove_dir::<String> as fn(_) -> _);
    black_box(std::fs::create_dir::<String> as fn(_) -> _);
    black_box(std::env::var_os::<String> as fn(_) -> _);
    black_box(std::backtrace::Backtrace::capture as fn() -> _);
    black_box(std::fs::write::<String, Vec<u8>> as fn(_, _) -> _);
    black_box(<std::io::Error as Debug>::fmt as fn(&_, &mut _) -> _);
    black_box(<std::io::Error as Display>::fmt as fn(&_, &mut _) -> _);
    black_box(<std::string::FromUtf8Error as Debug>::fmt as fn(&_, &mut _) -> _);
    black_box(<anyhow::Error as Debug>::fmt as fn(&_, &mut _) -> _);
}
