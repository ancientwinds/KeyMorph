//! Write an HTML chart of a NIST run.

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(dir) = args.next() else {
        eprintln!("usage: keymorph-visualizer <run-directory>");
        std::process::exit(2);
    };
    let path = std::path::Path::new(&dir).join("result.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|err| {
        eprintln!("no result: {err}");
        std::process::exit(1);
    });
    let html = keymorph_visualizer::render(&text).unwrap_or_else(|err| {
        eprintln!("{err}");
        std::process::exit(1);
    });
    let out = std::path::Path::new(&dir).join("chart.html");
    std::fs::write(&out, html).unwrap();
    println!("{}", out.display());
}
