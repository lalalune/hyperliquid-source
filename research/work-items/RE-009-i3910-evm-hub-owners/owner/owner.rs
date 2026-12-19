use dir_lifetime::{build_mode, singleton};

#[path = "../../../../src/node115-db/src/owned_db_home/directory.rs"]
mod directory;
pub use directory::OwnedDbDir;
