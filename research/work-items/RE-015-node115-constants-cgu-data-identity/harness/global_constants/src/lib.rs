#! [forbid(unsafe_code)]
pub mod aws_name;
pub mod static_config;
pub use aws_name::{aws_name_path, read_aws_name_fallback, AwsName, VariantNotFound};
pub use static_config::{cham_dir, home_dir, read_aws_name, StaticConfig, STATIC_CONFIG};
pub mod chain;
pub use chain::Chain;
