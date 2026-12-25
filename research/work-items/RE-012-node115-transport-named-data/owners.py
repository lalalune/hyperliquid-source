"""address -> (component, dependency, what it is). A static belongs to the component that registered its initializer or
source; a location or text of a crate gets the crate's tag."""
CRATE = 'vendored-crates'
OWNERS = {
    0x644ac38: ('transport', CRATE, 'panic location, lz4_flex block/compress.rs:629:15'),
    0x644ac50: ('transport', CRATE, 'panic location, lz4_flex block/compress.rs:680:18'),
    0x644ac68: ('transport', CRATE, 'panic location, lz4_flex block/compress.rs:682:29'),
    0x64bac50: ('transport', CRATE, 'panic location, lz4_flex block/compress.rs:629:15'),
    0x64bac68: ('transport', CRATE, 'panic location, lz4_flex block/compress.rs:680:18'),
    0x64bac80: ('transport', CRATE, 'panic location, lz4_flex block/compress.rs:682:29'),
    0x64965c8: ('transport', None, 'lock profile factory closure vtable and thread-local key'),
    0x443c67: ('foundation', None, 'format pieces of the FileModTimeTracker error'),
    0x5f73f2: ('transport', None, 'type name EvmKvsMsg'),
    0x606dc4: ('transport', None, 'type name BroadcastGroup'),
    0x60f742: ('transport', None, 'type name TcpId'),
    0x64f0190: ('node-runtime', None, 'LazyLock<String> of the program name, not yet initialized'),
    0x64fdc20: ('transport', None, 'LazyLock of the TCP traffic registry, not yet initialized'),
    0x64fdc60: ('transport', None, 'LazyLock of the TCP traffic report task, not yet initialized'),
    0x64fdc70: ('transport', None, 'LazyLock of the LZ4 timing observers, not yet initialized'),
    0x64fdcb0: ('transport', None, 'LazyLock of the LZ4 report task, not yet initialized'),
    0x64fdcc0: ('transport', None, 'LazyLock of the LZ4 registry, not yet initialized'),
}
