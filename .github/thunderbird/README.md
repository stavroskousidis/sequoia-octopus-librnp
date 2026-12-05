# Thunderbird's OpenPGP tests with the Octopus

Fork-only directory of `stavroskousidis/sequoia-octopus-librnp`, used by `.github/workflows/thunderbird.yml`. It is not part of the upstream series. The master copy is `fork-files/sequoia-octopus-librnp/.github/thunderbird/` in `stavroskousidis/pqc-octopus`.

The workflow runs Thunderbird's own OpenPGP tests twice with the same Thunderbird, in one job in a Fedora 45 container: with the `librnp.so` that Mozilla ships (the control), and with the Octopus copied over it. It then compares the two runs test file by test file with `expected-results.tsv`. This is what upstream's CI does in `.gitlab-ci.yml` (template `.thunderbird-tests`), with three differences: the Thunderbird is the pinned release instead of a prebuilt image of beta or ESR, there is a control run, and the result is a table instead of pass or fail.

## Files

| File | Purpose |
|---|---|
| `find-artifact-task.py` | Finds the Taskcluster task of Mozilla's linux64 build for a Thunderbird commit, or checks a given task: name, Firefox and comm revisions, version, and the two archives an artifact build needs. For a branch on Thunderbird's `main`, finds the shippable comm-central build of its base (or of the nearest earlier commit of `main` that has one) and the Firefox commit of that build |
| `run-tests.sh` | Runs `mach test --headless` on `comm/mail/extensions/openpgp/test` and `comm/mail/test/browser/openpgp` with whatever is installed as `dist/bin/librnp.so`, records which library that was, and fails if the output shows the wrong one (lines starting with `sequoia-octopus:` in the control, or none in the Octopus run) |
| `compare-logs.py` | Reads the two structured logs, derives one outcome per test file and run (`pass`, `fail`, `skip`, `no-result`, `absent`), prints a summary with the checks that failed, and compares the outcomes with `expected-results.tsv`. Fails as well if a run reports a crash, an error of the harness or a suite that did not end, whatever the table says |
| `test-compare-logs.py` | Self-test of `compare-logs.py` on small logs it writes itself: the cases in which the comparison must fail. The job runs it before it clones anything |
| `test-find-artifact-task.py` | Self-test of `find-artifact-task.py` against a fake Taskcluster, Lando and Mercurial in memory: the builds it must refuse (no build, another task, wrong name, branch, Firefox repository or version, no Firefox revision or no Lando mapping, a missing archive, a source stamp that differs) and the ones it must accept, in both modes. The job runs it before it clones anything |
| `expected-results.tsv` | The recorded outcomes. The job is green only if a run reproduces every line |

## How the job gets a Thunderbird without compiling one

An artifact build (`ac_add_options --enable-artifact-builds`): `mach build` downloads Mozilla's own build of the same source from Taskcluster, together with its test archive, and installs both into the object directory. Thunderbird's JavaScript, XHTML and Fluent files are taken from the checkout, so a patched checkout is tested with its patches as long as it changes no compiled code. The source is a shallow clone of `mozilla-firefox/firefox` at the tag that `.gecko_rev.yml` of the Thunderbird commit names, with Thunderbird as its subdirectory `comm`.

The workflow passes the task to `mach` in `MOZ_ARTIFACT_TASK`. For the pinned tag the task id is written in the workflow; `find-artifact-task.py` checks on every run that it still is the build of the pinned source.

## Rules

- No test is excluded, skipped or marked as expected to fail in Thunderbird's manifests. A test that fails stays in the run; its line in `expected-results.tsv` says so, and the header of that file says what is known about it.
- A failure counts against the Octopus only if the control passes. A test that fails in the control is recorded as `fail` in both columns.
- A line of `expected-results.tsv` changes in the same commit as the change that causes it.
- Only the test keys and messages of Thunderbird's own test suite are used. The job runs in a fresh container with an empty home directory.

## Moving the pin

Change `PIN_TB_REF` and `PIN_TB_COMMIT` in the workflow, set `PIN_FX_COMMIT` to the commit of the Firefox tag that the new `.gecko_rev.yml` names, and empty `PIN_ARTIFACT_TASK`. These four lines are the only place that names the pin: what a run checks out follows from them. The next run prints the task it finds; write that id into the workflow, and record the new outcomes from the section "results" of the step "Compare the two runs with the recorded results", together with the header of `expected-results.tsv`.

## Branches on Thunderbird's `main`

`main` of `thunderbird/thunderbird-desktop` pins no Firefox revision in `.gecko_rev.yml`. When the Thunderbird under test is such a branch (for example `upstream/rfc9980` of the Thunderbird fork), the job finds the commit of upstream `main` that the branch is based on, takes Mozilla's shippable comm-central build of that commit from the Taskcluster index (or of the nearest earlier commit of `main` that has one, since commits marked DONTBUILD have none, and prints which files differ between the two), maps the build's mozilla-central revision to the commit of `mozilla-firefox/firefox` with Mozilla's Lando service, and checks that commit out. Such a run is started by hand and is not judged against `expected-results.tsv`; its table is compared with the recorded results by whoever reads it.

## Lint

With the input `lint`, the job runs `mach commlint` (Thunderbird's linters: ESLint with Prettier, Stylelint, Fluent, the test manifests, file whitespace and others) on the files that the branch's commits change after its base: the pinned commit for a branch on the pinned release, the commit of upstream `main` for a branch on `main`. Commits whose subject starts with `fork:` are left out. Warnings are shown (`--warnings=soft`); only errors fail the job. The output is `lint.log` among the logs.

## Starting a run by hand

`workflow_dispatch` with the inputs `thunderbird_repository`, `thunderbird_ref`, `artifact_task`, `tests` and `lint`; an empty input means the pin, or the two OpenPGP directories. With another Thunderbird or other test paths the job compares the two runs and prints the table, and does not judge them against `expected-results.tsv`. Only a run started by hand can be unjudged: on a push or a pull request the job fails if it would not compare.
