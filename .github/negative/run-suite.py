#!/usr/bin/env python3
# Fork-only file. Master copy: stavroskousidis/pqc-octopus,
# fork-files/sequoia-octopus-librnp/.github/negative/run-suite.py.
#
# Runs the negative tests of RFC 9980 listed in tests.tsv as one suite.
#
#   run-suite.py TESTS.TSV -- CARGO TEST COMMAND...
#
# The cargo command is run once, with every listed test as an exact filter.
# The suite passes only if each listed test ran exactly once and passed,
# and nothing else ran. Prints one line per test: result, section, test,
# rule. The output of the test binary goes to negative-tests.log in the
# working directory; on failure, its end is printed.

import re
import subprocess
import sys


def read_list(path):
    tests = []
    with open(path, encoding="utf-8") as f:
        lines = [l.rstrip("\n") for l in f if not l.startswith("#")]
    header, rows = lines[0], lines[1:]
    if header.split("\t") != ["test", "section", "rule"]:
        sys.exit(f"{path}: unexpected header: {header!r}")
    for n, line in enumerate(rows, 2):
        if not line.strip():
            continue
        fields = line.split("\t")
        if len(fields) != 3 or not all(fields):
            sys.exit(f"{path}: line {n}: expected three fields: {line!r}")
        tests.append(tuple(fields))
    names = [t[0] for t in tests]
    if len(set(names)) != len(names):
        sys.exit(f"{path}: a test is listed twice")
    if not tests:
        sys.exit(f"{path}: no tests")
    return tests


def main():
    args = sys.argv[1:]
    if len(args) < 3 or args[1] != "--":
        sys.exit(__doc__ or "usage: run-suite.py TESTS.TSV -- CARGO TEST ...")
    tests = read_list(args[0])
    command = args[2:] + ["--", "--exact"] + [t[0] for t in tests]

    print("+", " ".join(args[2:]), "-- --exact <%d tests>" % len(tests),
          flush=True)
    with open("negative-tests.log", "w", encoding="utf-8") as log:
        proc = subprocess.run(command, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True,
                              errors="replace")
        log.write(proc.stdout)

    results = {}
    for m in re.finditer(r"^test (\S+) \.\.\. (ok|FAILED|ignored)\b",
                         proc.stdout, re.M):
        results.setdefault(m.group(1), []).append(m.group(2))

    failed = False
    width = max(len(t[0]) for t in tests)
    for name, section, rule in tests:
        r = results.get(name, [])
        status = r[0] if len(r) == 1 else ("missing" if not r else "twice")
        if status != "ok":
            failed = True
        print(f"{status:8} {section:42} {name:{width}} {rule}")
    extra = sorted(set(results) - {t[0] for t in tests})
    for name in extra:
        failed = True
        print(f"{'extra':8} {'':42} {name:{width}} not in the list")

    summary = re.findall(r"^test result: .*$", proc.stdout, re.M)
    print()
    print("\n".join(summary) or "no test result line")
    print(f"{len(tests)} listed, "
          f"{sum(1 for t in tests if results.get(t[0]) == ['ok'])} passed, "
          f"cargo exit status {proc.returncode}")
    if failed or proc.returncode != 0:
        print("\nEnd of negative-tests.log:")
        print("\n".join(proc.stdout.splitlines()[-80:]))
        sys.exit(1)


if __name__ == "__main__":
    main()
