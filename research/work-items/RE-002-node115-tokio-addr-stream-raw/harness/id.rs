//! Standalone metadata control for the concrete I/O type.
#[no_mangle]
pub fn addr_stream_id() -> std::any::TypeId {
    std::any::TypeId::of::<hyper::server::conn::AddrStream>()
}
