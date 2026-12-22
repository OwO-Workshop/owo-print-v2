// SPDX-License-Identifier: Apache-2.0

//! `owo-printd` daemon entry point: connects outbound-only to `owod.sock` over `AF_UNIX`,
//! seeds the local model library (`~/.owo/products/print/models/3DBenchy.stl`), registers
//! the lean 13-tool `AbilityManifest`, publishes `print.status`, and serves `service.call`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use owo_printd::daemon::{connect_and_run, resolve_socket_path};
use owo_printd::models::ModelLibrary;
use owo_printd::service::PrintService;

fn main() -> ExitCode {
    let mut cli_socket: Option<PathBuf> = None;
    let mut doctor = false;
    let mut args = std::env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--version" | "-V" => {
                println!("owo-printd {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: owo-printd [--socket <path>] [--doctor] [--version]\n\
                     Connects outbound-only to owod.sock ($OWO_CTL_SOCK or ~/.owo/global/run/owod.sock)."
                );
                return ExitCode::SUCCESS;
            }
            "--doctor" => {
                doctor = true;
            }
            "--socket" => {
                let Some(val) = args.next() else {
                    eprintln!("owo-printd: --socket requires a path argument");
                    return ExitCode::FAILURE;
                };
                cli_socket = Some(PathBuf::from(val));
            }
            other => {
                eprintln!("owo-printd: unknown argument '{other}'");
                return ExitCode::FAILURE;
            }
        }
    }

    let socket_path = resolve_socket_path(cli_socket.as_deref());
    let models = match ModelLibrary::open_default() {
        Ok(lib) => lib,
        Err(err) => {
            eprintln!("owo-printd: failed to initialize model library: {err}");
            return ExitCode::FAILURE;
        }
    };

    if doctor {
        println!(
            "owo-printd {} doctor: socket={} models_dir={}",
            env!("CARGO_PKG_VERSION"),
            socket_path.display(),
            models.root().display()
        );
        return ExitCode::SUCCESS;
    }

    let service = Arc::new(PrintService::new(models));
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("owo-printd: failed to start async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    match rt.block_on(connect_and_run(&socket_path, service)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("owo-printd: daemon exited with error: {err}");
            ExitCode::FAILURE
        }
    }
}
