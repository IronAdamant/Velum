#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    let code = velum::cli::run_from_env();
    ExitCode::from(code)
}
