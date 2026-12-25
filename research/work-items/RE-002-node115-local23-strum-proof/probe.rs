// Force code generation only. No executable is run.
#[cfg(aws)]
fn main() {
    let _: Result<global_constants::AwsName, strum::ParseError> =
        std::hint::black_box("Ec").parse();
    std::hint::black_box(global_constants::read_aws_name_fallback as fn() -> _);
}

#[cfg(not(aws))]
fn main() {
    let error = strum::ParseError::VariantNotFound;
    std::hint::black_box(&error as &dyn core::fmt::Debug);
}
