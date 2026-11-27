//! SP 800-22 Rev 1a decision harness.
//!
//! A missing test, an empty bit string, a sequence too short for a procedure,
//! or a legacy `BITS_NEEDED = 0` excursion runner fails the process. Every
//! partition of a multi-p-value test (templates, serial, cumulative sums,
//! excursions) has to pass the same proportion and uniformity rule.
//! `pass_recorded` is true only when that happened. This crate does not turn
//! a skipped test into a pass.

mod math;
mod sp800;

use std::thread;

pub use sp800::{read_sequence, template_count, Reading, APEN_M, BLOCK_M, LINEAR_M, SERIAL_M, TEMPLATE_M};

pub const SIGNIFICANCE: f64 = 0.01;
pub const UNIFORMITY_FLOOR: f64 = 0.0001;

pub const PROCEDURES: [&str; 15] = [
    "frequency",
    "block_frequency",
    "runs",
    "longest_run",
    "rank",
    "spectral",
    "non_overlapping_template",
    "overlapping_template",
    "universal",
    "linear_complexity",
    "serial",
    "approximate_entropy",
    "cumulative_sums",
    "random_excursions",
    "random_excursions_variant",
];

#[derive(Clone, Debug)]
pub struct SequenceReport {
    pub name: String,
    pub p_value: Option<f64>,
    pub passed: bool,
    pub applicable: bool,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct SuiteReport {
    pub bits: usize,
    pub sequences: usize,
    pub tests: Vec<SequenceReport>,
    pub pass_recorded: bool,
}

/// The 2015 analyzer constant. Using it as the runner is a failed process.
pub fn legacy_bits_needed_rejected(bits_needed: u64) -> Result<(), &'static str> {
    if bits_needed == 0 {
        Err("BITS_NEEDED = 0 is not a run")
    } else {
        Ok(())
    }
}

pub fn bits_msb(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 8);
    for byte in bytes {
        for shift in (0..8).rev() {
            out.push((byte >> shift) & 1);
        }
    }
    out
}

fn proportion_threshold(sequences: usize) -> f64 {
    let alpha = SIGNIFICANCE;
    let m = sequences as f64;
    (1.0 - alpha) - 3.0 * ((1.0 - alpha) * alpha / m).sqrt()
}

fn chi_uniform(p_values: &[f64]) -> f64 {
    if p_values.len() < 10 {
        return 0.0;
    }
    let mut bins = [0usize; 10];
    for p in p_values {
        let mut bin = (*p * 10.0).floor() as usize;
        if bin > 9 {
            bin = 9;
        }
        bins[bin] += 1;
    }
    let expected = p_values.len() as f64 / 10.0;
    let mut chi = 0.0;
    for count in bins {
        let diff = count as f64 - expected;
        chi += diff * diff / expected;
    }
    math::gamma_q(4.5, chi / 2.0)
}

/// Assess equal-length slices of one buffer. Short slices fail the record
/// because the procedures that need a longer input are not executed.
pub fn run_suite(bytes: &[u8], sequences: usize) -> SuiteReport {
    let bits = bits_msb(bytes);
    if bits.is_empty() || sequences == 0 {
        return SuiteReport {
            bits: bits.len(),
            sequences,
            tests: vec![fail("suite", "empty input")],
            pass_recorded: false,
        };
    }
    let width = bits.len() / sequences;
    if width == 0 {
        return SuiteReport {
            bits: bits.len(),
            sequences,
            tests: vec![fail("suite", "sequence width is zero")],
            pass_recorded: false,
        };
    }
    let slices: Vec<&[u8]> = (0..sequences)
        .map(|seq| &bits[seq * width..(seq + 1) * width])
        .collect();
    decide(&slices)
}

/// Assess one byte string per sequence. The bits of each string are MSB first.
pub fn assess_byte_sequences(sequences: &[Vec<u8>]) -> SuiteReport {
    let mut assessment = Assessment::new();
    if assessment.add_bytes(sequences).is_err() {
        return SuiteReport {
            bits: 0,
            sequences: sequences.len(),
            tests: vec![fail("suite", "empty input")],
            pass_recorded: false,
        };
    }
    assessment.finish()
}

/// Accumulates sequence readings so a long pad can be dropped as it is read.
pub struct Assessment {
    readings: Vec<Vec<sp800::Reading>>,
    bits: usize,
}

impl Assessment {
    pub fn new() -> Self {
        Self {
            readings: Vec::new(),
            bits: 0,
        }
    }

    pub fn add_bytes(&mut self, sequences: &[Vec<u8>]) -> Result<(), ()> {
        if sequences.is_empty() || sequences.iter().any(|seq| seq.is_empty()) {
            return Err(());
        }
        let workers = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(sequences.len());
        let mut batch = Vec::with_capacity(sequences.len());
        batch.resize_with(sequences.len(), Vec::new);
        thread::scope(|scope| {
            let span = (sequences.len() + workers - 1) / workers;
            let mut offset = 0;
            for slot in batch.chunks_mut(span) {
                let bytes = &sequences[offset..offset + slot.len()];
                offset += slot.len();
                scope.spawn(move || {
                    for (slot, bytes) in slot.iter_mut().zip(bytes.iter()) {
                        let bits = bits_msb(bytes);
                        *slot = sp800::read_sequence(&bits);
                    }
                });
            }
        });
        self.bits += sequences.iter().map(|seq| seq.len() * 8).sum::<usize>();
        self.readings.extend(batch);
        Ok(())
    }

    pub fn finish(self) -> SuiteReport {
        decide_readings(&self.readings, self.bits)
    }
}

fn decide(slices: &[&[u8]]) -> SuiteReport {
    let readings: Vec<Vec<sp800::Reading>> = slices.iter().map(|bits| sp800::read_sequence(bits)).collect();
    let bits = slices.iter().map(|bits| bits.len()).sum();
    decide_readings(&readings, bits)
}

fn decide_readings(readings: &[Vec<sp800::Reading>], bits: usize) -> SuiteReport {
    if readings.is_empty() || readings.iter().any(|row| row.len() != PROCEDURES.len()) {
        return SuiteReport {
            bits,
            sequences: readings.len(),
            tests: vec![fail("suite", "a sequence did not return every procedure")],
            pass_recorded: false,
        };
    }
    let mut tests = Vec::with_capacity(PROCEDURES.len());
    for (index, name) in PROCEDURES.iter().enumerate() {
        let column_count = readings[0][index].columns.len();
        let unavailable = readings.iter().find_map(|row| row[index].unavailable);
        if readings.iter().any(|row| row[index].name != *name) {
            tests.push(fail(name, "procedure name mismatch"));
            continue;
        }
        if let Some(why) = unavailable {
            tests.push(fail(name, why));
            continue;
        }
        if readings.iter().any(|row| row[index].unavailable.is_some()) {
            tests.push(fail(name, "procedure unavailable on a sequence"));
            continue;
        }
        if column_count == 0 {
            tests.push(fail(name, "procedure produced no partition"));
            continue;
        }
        if readings.iter().any(|row| row[index].columns.len() != column_count) {
            tests.push(fail(name, "partition count changed between sequences"));
            continue;
        }
        let mut failed_partitions = 0usize;
        let mut min_proportion: f64 = 1.0;
        let mut min_uniformity: f64 = 1.0;
        let mut saw_uniformity = false;
        for column in 0..column_count {
            let p_values: Vec<f64> = readings
                .iter()
                .filter_map(|row| row[index].columns[column])
                .collect();
            if p_values.is_empty() {
                failed_partitions += 1;
                min_proportion = 0.0;
                min_uniformity = 0.0;
                saw_uniformity = true;
                continue;
            }
            let passed = p_values.iter().filter(|p| **p >= SIGNIFICANCE).count();
            let proportion = passed as f64 / p_values.len() as f64;
            let proportion_ok = p_values.len() >= 10 && proportion >= proportion_threshold(p_values.len());
            let uniformity = chi_uniform(&p_values);
            let uniformity_ok = p_values.len() >= 10 && uniformity >= UNIFORMITY_FLOOR;
            if !proportion_ok || !uniformity_ok {
                failed_partitions += 1;
            }
            min_proportion = min_proportion.min(proportion);
            min_uniformity = min_uniformity.min(uniformity);
            saw_uniformity = true;
        }
        let _ = saw_uniformity;
        tests.push(SequenceReport {
            name: (*name).to_string(),
            p_value: Some(min_uniformity),
            passed: failed_partitions == 0,
            applicable: true,
            detail: format!(
                "proportion={min_proportion:.4} uniformity={min_uniformity:.6} partitions={column_count} failed={failed_partitions}"
            ),
        });
    }
    let pass_recorded = tests.len() == PROCEDURES.len()
        && tests.iter().all(|test| test.passed && test.applicable)
        && tests.iter().all(|test| PROCEDURES.iter().any(|name| name == &test.name));
    SuiteReport {
        bits,
        sequences: readings.len(),
        tests,
        pass_recorded,
    }
}

fn fail(name: &str, detail: &str) -> SequenceReport {
    SequenceReport {
        name: name.to_string(),
        p_value: None,
        passed: false,
        applicable: false,
        detail: detail.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_bits_do_not_pass() {
        let report = run_suite(&[], 1);
        assert!(!report.pass_recorded);
    }

    #[test]
    fn legacy_zero_bit_request_fails() {
        assert!(legacy_bits_needed_rejected(0).is_err());
    }

    #[test]
    fn short_input_does_not_record_a_pass_and_names_every_procedure() {
        let report = run_suite(&[0u8; 64], 2);
        assert!(!report.pass_recorded);
        assert!(report.tests.iter().all(|test| test.detail != "not executed"));
        for name in PROCEDURES {
            assert!(
                report.tests.iter().any(|test| test.name == name),
                "missing {name}"
            );
        }
    }

    #[test]
    fn template_file_is_the_full_catalog() {
        assert_eq!(template_count(), 148);
    }
}
