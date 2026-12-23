
/// Keeps one use of an I/O error behind a vtable in the codegen unit that holds the MessagePack readers.
/// With such a use LLVM leaves the drop glue of the error taking a pointer, as the 209-byte copy in #115 does.
pub trait Keep { fn keep(&self, error: std::io::Error); }
impl<R, C: rmp_serde::config::SerializerConfig> Keep for rmp_serde::Deserializer<R, C> { #[inline(never)]
    fn keep(&self, error: std::io::Error) { std::hint::black_box(&error as &dyn std::error::Error); }
}
pub fn keep_error_vtable(error: std::io::Error) { rmp_serde::Deserializer::from_read_ref(&b""[..]).keep(error) }
