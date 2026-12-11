use crate::core::event::{Harness, HookEvent};

pub mod agy;
pub mod claude;
pub mod codex;
pub mod cursor;

pub fn run_cli(harness: Harness, event: HookEvent, extra_args: &[String]) -> u8 {
    match harness {
        Harness::Claude => claude::run(event, extra_args),
        Harness::Codex => codex::run(event, extra_args),
        Harness::Cursor => cursor::run(event, extra_args),
        Harness::Agy => agy::run(event, extra_args),
    }
}
