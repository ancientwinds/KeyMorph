# Running the NIST suite

`keymorph-nist` reads pad bytes, most significant bit first, and runs all fifteen SP 800-22 procedures. A procedure that is skipped fails the record. The decision rule is significance 0.01 and a uniformity floor of 0.0001. A partition passes when the fraction of p-values at least 0.01 is at least `(1 − α) − 3√((1 − α)α / m)`, compared as a real number, and the ten-bin uniformity p-value is at least 0.0001. Every partition of a procedure has to pass. The threshold is not truncated to an integer.

An excursion sequence with fewer cycles than `max(0.005√n, 500)` is left out of that procedure's `m`. If every sequence is left out, the procedure fails. A length below a procedure's minimum fails that procedure.

The default sample is 1000 sequences of 2^20 bits from `State::generate`: N = 32, 256 rule sets, impacts ±1 through ±32 excluding 0, delays 0 through 4, then the Definition 7 pad. It is not a 32-byte seed. `KEYMORPH_NIST_SEQUENCES` and `KEYMORPH_NIST_BITS` override the sample. The bit length has to be a positive power of two.

```
cargo run --release -p keymorph-nist
cargo run -p keymorph-analyzer -- keymorph-nist/runs/successor
cargo run -p keymorph-visualizer -- keymorph-nist/runs/successor
```

`KEYMORPH_NIST_SUCCESSOR_ONLY=1` writes only `keymorph-nist/runs/successor/`. `KEYMORPH_NIST_FIXTURE_ONLY=1` writes only `keymorph-nist/runs/fixture-2015/` from the Java `Random(1)` state in `keymorph-core/tests/fixtures/km-java-state.bin`. The analyzer exits 0 when `pass_recorded` is true and exits 1 otherwise. The visualizer's pass sentence is "The suite did not reject this sample. Theorem 27 applies if H1–H4 hold." Otherwise the banner says a pass is not recorded. The page still says the chart is not Theorem 5.

`cargo test` does not run this sample. The files already in the tree are the record from the draws that produced them:

- `keymorph-nist/runs/successor/result.json` has `pass_recorded: true`. It is the sixth draw of 1000 sequences of 2^20 bits. The first five missed the proportion line and were not edited. The chart uses the pass sentence.
- `keymorph-nist/runs/fixture-2015/result.json` has `pass_recorded: false`. All fifteen procedures ran. One non-overlapping template partition is at proportion 0.9790. The analyzer exits 1 on that directory. The fixture walk is deterministic, so it was not rerun into a pass.

A pass on one directory does not license a sentence about the other. The input is the pad, not English ciphertext and not signatures.
