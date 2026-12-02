//! Record one SP 800-22 run of a successor pad and one of the 2015 fixture.
//!
//! The default sample is 1000 sequences of 2^20 bits. That is long enough for
//! the spectral, universal, and excursion procedures, and long enough that the
//! template partitions are not decided by one sequence. `pass_recorded` is
//! true only when every partition passes the suite's proportion and uniformity
//! rule. This binary does not edit a failing p-value and does not treat a
//! skip as a pass.
//!
//! `KEYMORPH_NIST_SEQUENCES` and `KEYMORPH_NIST_BITS` override the sample.
//! `KEYMORPH_NIST_SUCCESSOR_ONLY=1` skips the fixture directory.

use std::fs;
use std::path::Path;

use keymorph_core::map::{evolve_factor0, kappa, Agent, Rule, RuleSet, State, N};
use keymorph_nist::{Assessment, SuiteReport, APEN_M, BLOCK_M, LINEAR_M, SERIAL_M, TEMPLATE_M};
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
    let sequences = std::env::var("KEYMORPH_NIST_SEQUENCES")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(1000);
    let bits = std::env::var("KEYMORPH_NIST_BITS")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(1_048_576usize);
    let successor_only = std::env::var("KEYMORPH_NIST_SUCCESSOR_ONLY").ok().as_deref() == Some("1");
    let fixture_only = std::env::var("KEYMORPH_NIST_FIXTURE_ONLY").ok().as_deref() == Some("1");
    if bits == 0 || bits % 8 != 0 || sequences == 0 || !bits.is_power_of_two() {
        eprintln!("sample length must be a positive power of two, in bits");
        std::process::exit(2);
    }
    let bytes = bits / 8;
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("runs");
    if !fixture_only {
        let mut rng = OsEntropy;
        let successor = State::generate(&mut rng);
        eprintln!("successor pad: {sequences} x {bits} bits, N={N}");
        let report = assess_walk(&successor, bytes, sequences);
        write_run(
            &root.join("successor"),
            &format!(
                "OsRng full state, N={N}, 256 rule sets, impacts ±1..=32, delays 0..=4. Definition 7 pad. Not a 32-byte seed. {sequences} sequences of {bits} bits. block M={BLOCK_M}, template m={TEMPLATE_M} (148), serial m={SERIAL_M}, approximate entropy m={APEN_M}, linear M={LINEAR_M}."
            ),
            "The 2015 Rijndael ciphertext and Stream_Java are not this sample.",
            report,
        );
        if successor_only {
            return;
        }
    }
    let fixture = include_bytes!("../../keymorph-core/tests/fixtures/km-java-state.bin");
    let mut off = 4usize;
    let java = read_java_state(fixture, &mut off);
    eprintln!("fixture pad: {sequences} x {bits} bits");
    let report = assess_walk(&java, bytes, sequences);
    write_run(
        &root.join("fixture-2015"),
        "kappa of factor-0 walks of the Random(1) Java state. Not Rijndael. Not a stored 2015 p-value.",
        "A pass here would not license a sentence about the successor, and the reverse is also not a license.",
        report,
    );
}

fn assess_walk(state: &State, bytes: usize, sequences: usize) -> SuiteReport {
    let mut clone = state.clone();
    let mut assessment = Assessment::new();
    let mut batch = Vec::new();
    for seq in 0..sequences {
        let mut buf = Vec::with_capacity(bytes);
        while buf.len() < bytes {
            let block = kappa(&clone);
            let need = bytes - buf.len();
            let take = need.min(N);
            buf.extend_from_slice(&block[..take]);
            evolve_factor0(&mut clone);
        }
        batch.push(buf);
        if batch.len() == 4 || seq + 1 == sequences {
            assessment.add_bytes(&batch).expect("sequence bytes");
            batch.clear();
            eprintln!("assessed {}/{sequences}", seq + 1);
        }
    }
    assessment.finish()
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
        "{{\n  \"pass_recorded\": {},\n  \"generator\": \"{}\",\n  \"commit\": \"recorded with this tree\",\n  \"bits\": {},\n  \"sequences\": {},\n  \"significance\": 0.01,\n  \"uniformity_floor\": 0.0001,\n  \"note\": \"{}\",\n  \"reason\": \"A skipped SP 800-22 test fails the record. This is not a NIST pass unless pass_recorded is true.\",\n  \"tests\": [\n{tests}\n  ]\n}}\n",
        report.pass_recorded,
        json_escape(generator),
        report.bits,
        report.sequences,
        json_escape(note)
    );
    let path = dir.join("result.json");
    fs::write(&path, body).unwrap();
    println!("{} pass_recorded={}", path.display(), report.pass_recorded);
    for test in &report.tests {
        println!(
            "  {} passed={} applicable={} p={} {}",
            test.name,
            test.passed,
            test.applicable,
            test.p_value
                .map(|p| format!("{p:.6}"))
                .unwrap_or_else(|| "none".to_string()),
            test.detail
        );
    }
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
