use bincode_fork::CertificateTail;

type Entry = ([u8; 20], CertificateTail);

fn main() {
    assert_eq!(
        (
            size_of::<Entry>(),
            std::mem::offset_of!(Entry, 0),
            std::mem::offset_of!(Entry, 1),
            size_of::<bincode_fork::CertificateMap<CertificateTail>>()
        ),
        (96, 0, 24, 32)
    );
    println!(
        "entry {} address offset {} tail offset {} map {}",
        size_of::<Entry>(),
        std::mem::offset_of!(Entry, 0),
        std::mem::offset_of!(Entry, 1),
        size_of::<bincode_fork::CertificateMap<CertificateTail>>()
    );
}
