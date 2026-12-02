//! Print one NIST run directory. A missing file is a failure, not a pass.

use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(dir) = args.next() else {
        eprintln!("usage: keymorph-analyzer <run-directory>");
        return ExitCode::from(2);
    };
    let path = std::path::Path::new(&dir).join("result.json");
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("no result at {}: {err}", path.display());
            return ExitCode::from(1);
        }
    };
    let summary = match keymorph_analyzer::summarize(&text) {
        Ok(summary) => summary,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(1);
        }
    };
    print!("{}", summary.text);
    if summary.pass_recorded {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
