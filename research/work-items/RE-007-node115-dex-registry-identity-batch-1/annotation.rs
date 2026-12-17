// Projection for the 72 bytes following the key at 0x22b5990.
// Declaration order governs destruction. The compiler places the
// optional string last in memory in the measured x86-64 build.
#[derive(Clone, Debug, PartialEq)]
pub struct Annotation(pub String, pub Option<String>, pub Vec<String>);
