use nope::{
    core::event::{Harness, HookEvent},
    doctor, guards, harness, install, statusline,
};
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "nope <command>\n\
         \n\
         Commands:\n\
         \x20 hook <claude|codex|cursor|agy> <event>   Run unified hook pipeline for one harness event\n\
         \x20 verify <check> [args...]                 Run a check and record its exit against the current tree\n\
         \x20 privacy <claude|codex|cursor|agy|redact> Run standalone privacy guard / redactor\n\
         \x20 statusline                               Render 2-line Claude Code status bar\n\
         \x20 install [--apply] [--only ...] [--no-statusline] Wire hooks across installed harnesses\n\
         \x20 uninstall [--apply] [--only ...]         Remove nope hooks and statusline cleanly\n\
         \x20 handoff-pack [args...]                   Deterministic cross-provider handoff packer\n\
         \x20 doctor [--bench]                         Health check, state stats, latency benchmark\n\
         \x20 gc [--vacuum] [--prune-legacy]           Expire stale state & compact SQLite DB"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }

    match args[0].as_str() {
        "hook" => {
            if args.len() < 3 {
                eprintln!("usage: nope hook <claude|codex|cursor|agy> <event>");
                return ExitCode::from(2);
            }
            let Some(h) = Harness::parse(&args[1]) else {
                eprintln!("unknown harness: {}", args[1]);
                return ExitCode::from(2);
            };
            let Some(ev) = HookEvent::parse(&args[2]) else {
                eprintln!("unknown hook event: {}", args[2]);
                return ExitCode::from(2);
            };
            let code = harness::run_cli(h, ev, &args[3..]);
            ExitCode::from(code)
        }
        "verify" => ExitCode::from(guards::verify::run_check(&args[1..]) as u8),
        "privacy" => {
            let code = guards::privacy::run_cli(&args[1..]);
            ExitCode::from(code)
        }
        "statusline" => {
            statusline::run_cli();
            ExitCode::SUCCESS
        }
        "install" => match install::run_cli(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("install error: {e}");
                ExitCode::from(1)
            }
        },
        "uninstall" => match install::run_uninstall_cli(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("uninstall error: {e}");
                ExitCode::from(1)
            }
        },
        "handoff-pack" => {
            let code = guards::session::run_handoff_pack_cli(&args[1..]);
            ExitCode::from(code)
        }
        "doctor" => {
            doctor::run_doctor(&args[1..]);
            ExitCode::SUCCESS
        }
        "gc" => {
            doctor::run_gc(&args[1..]);
            ExitCode::SUCCESS
        }
        "-h" | "--help" | "help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            print_usage();
            ExitCode::from(2)
        }
    }
}
