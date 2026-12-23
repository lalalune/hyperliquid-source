use node115_indexed_artifact_variant::IndexedArtifactVariant;
use std::io::{self, Read};

fn main() {
    let mut spelling = String::new();
    io::stdin().read_to_string(&mut spelling).unwrap();
    match IndexedArtifactVariant::try_from(spelling.as_str()) {
        Ok(v) => print!("{}", v.index()),
        Err(err) => print!("{err}"),
    }
}
