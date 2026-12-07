pub mod api;
pub mod app;
pub mod discovery;
mod features;
pub mod messages;
pub mod pairing;
pub mod platform;
pub mod redaction;
pub mod security;
pub mod session;
pub mod storage;
pub mod viewmodel;

use app::AppRuntime;
use eros::Context;

pub fn run() {
    if let Err(error) = run_result() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

fn run_result() -> eros::Result<()> {
    let runtime = AppRuntime::try_new().context("create application runtime")?;
    runtime.start().context("start application runtime")?;
    runtime.shutdown().context("shutdown application runtime")?;
    Ok(())
}
