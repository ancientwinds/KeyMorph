//! Record one SP 800-22 run of a successor pad and one of the 2015 fixture.
//!
//! `pass_recorded` is true only when `run_suite` says so. This binary does not
//! edit a failing p-value and does not treat a skip as a pass.

use std::fs;
use std::path::Path;

use keymorph_core::map::{Agent, Rule, RuleSet, State, N};
use keymorph_core::pad;
use keymorph_nist::{run_suite, SuiteReport};
use rand_core::{CryptoRng, RngCore};

struct OsEntropy;

impl RngCore for OsEntropy {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.fill_bytes(&mut buf);
        u32::from_le_bytes(buf)
    }
    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        getrandom::getrandom(dest).expect("os entropy");
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for OsEntropy {}

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("runs");
    let mut rng = OsEntropy;
    let successor = State::generate(&mut rng);
    let successor_pad = pad(&successor, 25_000);
    write_run(
        &root.join("successor"),
        "OsRng full state, Definition 7 pad. Not a 32-byte seed.",
        "The 2015 Rijndael ciphertext and Stream_Java are not this sample.",
        run_suite(successor_pad.as_slice(), 20),
    );

    let fixture = include_bytes!("../../keymorph-core/tests/fixtures/km-java-state.bin");
    let mut off = 4usize;
    let java = read_java_state(fixture, &mut off);
    let fixture_pad = pad(&java, 25_000);
    write_run(
        &root.join("fixture-2015"),
        "kappa of factor-0 walks of the Random(1) Java state. Not Rijndael. Not a stored 2015 p-value.",
        "A pass here would not license a sentence about the successor, and the reverse is also not a license.",
        run_suite(fixture_pad.as_slice(), 20),
    );
}

fn write_run(dir: &Path, generator: &str, note: &str, report: SuiteReport) {
    fs::create_dir_all(dir).unwrap();
    let mut tests = String::new();
    for (i, test) in report.tests.iter().enumerate() {
        if i > 0 {
            tests.push_str(",\n");
        }
        let p = match test.p_value {
            Some(p) => format!("{p}"),
            None => "null".to_string(),
        };
        tests.push_str(&format!(
            "    {{\"name\": \"{}\", \"p_value\": {p}, \"passed\": {}, \"applicable\": {}, \"detail\": \"{}\"}}",
            test.name,
            test.passed,
            test.applicable,
            json_escape(&test.detail)
        ));
    }
    let body = format!(
        "{{\n  \"pass_recorded\": {},\n  \"generator\": \"{}\",\n  \"commit\": \"recorded with this tree\",\n  \"bits\": {},\n  \"sequences\": {},\n  \"note\": \"{}\",\n  \"reason\": \"A skipped SP 800-22 test fails the record. This is not a NIST pass unless pass_recorded is true.\",\n  \"tests\": [\n{tests}\n  ]\n}}\n",
        report.pass_recorded,
        json_escape(generator),
        report.bits,
        report.sequences,
        json_escape(note)
    );
    let path = dir.join("result.json");
    fs::write(&path, body).unwrap();
    println!(
        "{} pass_recorded={}",
        path.display(),
        report.pass_recorded
    );
}

fn json_escape(text: &str) -> String {
    text.replace('\\', "\\\\").replace('"', "\\\"")
}

fn read_java_state(data: &[u8], off: &mut usize) -> State {
    let mut agents = Vec::with_capacity(N);
    for _ in 0..N {
        let level = data[*off] as i8;
        *off += 1;
        let mut pending_present = [0u8; 5];
        let mut pending_sum = [0i32; 5];
        for slot in 0..5 {
            pending_present[slot] = data[*off];
            *off += 1;
            let mut raw = [0u8; 4];
            raw.copy_from_slice(&data[*off..*off + 4]);
            pending_sum[slot] = i32::from_be_bytes(raw);
            *off += 4;
        }
        let mut rules = Vec::with_capacity(256);
        for _level in 0..256 {
            let self_impact = data[*off] as i8;
            *off += 1;
            let mut set = [Rule {
                destination: 0,
                impact: 0,
                delay: 0,
            }; N];
            for rule in &mut set {
                rule.destination = data[*off];
                *off += 1;
                rule.impact = data[*off] as i8;
                *off += 1;
                rule.delay = data[*off];
                *off += 1;
            }
            rules.push(RuleSet {
                self_impact,
                rules: set,
            });
        }
        agents.push(Agent {
            level,
            pending_present,
            pending_sum,
            rules,
        });
    }
    State { agents }
}
