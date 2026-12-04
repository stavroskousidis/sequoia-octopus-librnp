# The negative tests of RFC 9980 as one suite

Fork-only. Master copy: `stavroskousidis/pqc-octopus`,
`fork-files/sequoia-octopus-librnp/.github/negative/`. The choice of tests
and what each one shows is explained in `analysis/I1b-negative-tests.md`
there (work package I1b).

`tests.tsv` lists the unit tests that show that constructions RFC 9980
forbids are rejected and that unknown algorithms do no harm, one per line,
with the section and the rule. `run-suite.py` runs exactly these tests in
one `cargo test` call (each name as an exact filter) and passes only if
every listed test ran once and passed and nothing else ran. It prints one
line per test: result, section, test, rule.

The job `fedora` of `.github/workflows/ci.yml` runs the suite after the
full `cargo test`, with the shipping configuration (Fedora 45,
`crypto-openssl`). The tests run in the other jobs too, as part of
`cargo test`. Where a test needs the algorithms of RFC 9980, it shows its
rule only on a backend that has them, and checks the backend rather than
passing silently.

Locally:

    python3 .github/negative/run-suite.py .github/negative/tests.tsv -- \
      cargo test --no-default-features --features crypto-openssl --lib

When a test is renamed or added, change `tests.tsv` with it.
