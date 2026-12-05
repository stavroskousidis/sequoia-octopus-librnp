#!/usr/bin/env python3
"""Self-test of find-artifact-task.py.

Usage: test-find-artifact-task.py

Runs find-artifact-task.py against a fake Taskcluster, Lando and Mercurial
server held in memory (its function `get` is replaced; nothing goes over
the network), and checks the exit status and the files it writes.  The
cases are the ones in which a wrong build must be refused, for the release
mode and for the trunk mode (branches on Thunderbird's `main`), and the
ones that must be accepted.  Needs only the Python standard library.  The
exit status is 0 only if every case behaves as stated here.
"""
import contextlib
import copy
import importlib.util
import io
import os
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "find_artifact_task", os.path.join(HERE, "find-artifact-task.py"))
fat = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fat)

ROOT = fat.ROOT
VERSION = "164.0a1"
# Commits of main, newest first: the base is a DONTBUILD commit without a
# build, its parent has one, the commit before that has another.
BASE, PARENT, OLDER = "b" * 40, "p" * 40, "o" * 40
COMM_HG, GECKO_HG, GECKO_GIT = "c" * 40, "a" * 40, "e" * 40


def trunk_server():
    """The responses of a correct world for the trunk mode."""
    def task(task_id, comm_hg):
        return {
            "metadata": {"name": "build-linux64-shippable/opt"},
            "created": "2026-12-05T00:37:16Z",
            "expires": "2027-12-05T00:37:16Z",
            "payload": {"env": {
                "COMM_HEAD_REV": comm_hg,
                "GECKO_HEAD_REV": GECKO_HG,
                "GECKO_HEAD_REPOSITORY": "https://hg.mozilla.org/mozilla-central",
                "MH_BRANCH": "comm-central",
            }},
        }
    ns = "%s/api/index/v1/task/comm.v2.comm-central.shippable.revision.%s.thunderbird.linux64-opt"
    return {
        ns % (ROOT, PARENT): {"taskId": "TPARENT"},
        ns % (ROOT, OLDER): {"taskId": "TOLDER"},
        "%s/api/queue/v1/task/TPARENT" % ROOT: task("TPARENT", COMM_HG),
        "%s/api/queue/v1/task/TOLDER" % ROOT: task("TOLDER", "d" * 40),
        "%s/api/queue/v1/task/TPARENT/artifacts" % ROOT:
            {"artifacts": [{"name": n} for n in fat.NEEDED]},
        "%s/api/queue/v1/task/TOLDER/artifacts" % ROOT:
            {"artifacts": [{"name": n} for n in fat.NEEDED]},
        "%s/api/queue/v1/task/TPARENT/artifacts/public/build/target.json" % ROOT:
            {"moz_app_version": VERSION, "buildid": "20261205003402",
             "moz_source_repo": "https://hg.mozilla.org/comm-central",
             "moz_source_stamp": COMM_HG},
        "%s/api/queue/v1/task/TOLDER/artifacts/public/build/target.json" % ROOT:
            {"moz_app_version": VERSION, "buildid": "20261204195936",
             "moz_source_repo": "https://hg.mozilla.org/comm-central",
             "moz_source_stamp": "d" * 40},
        "%s/%s" % (fat.LANDO, GECKO_HG): {"git_hash": GECKO_GIT, "hg_hash": GECKO_HG},
    }


PIN_TAG, PIN_GIT, PIN_HG, PIN_GECKO = "THUNDERBIRD_161_0_RELEASE", "1" * 40, "2" * 40, "3" * 40


def release_server():
    """The responses of a correct world for the release mode."""
    return {
        "%s/json-rev/%s" % (fat.HG, PIN_TAG): {"node": PIN_HG},
        "%s/api/queue/v1/task/TPIN" % ROOT: {
            "metadata": {"name": "build-linux64-shippable/opt"},
            "created": "2026-11-20T17:17:16Z",
            "payload": {"env": {"COMM_HEAD_REV": PIN_HG, "GECKO_HEAD_REV": PIN_GECKO}},
        },
        "%s/api/queue/v1/task/TPIN/artifacts" % ROOT:
            {"artifacts": [{"name": n} for n in fat.NEEDED]},
        "%s/api/queue/v1/task/TPIN/artifacts/public/build/target.json" % ROOT:
            {"moz_app_version": "161.0", "moz_source_stamp": PIN_HG},
    }


failures = []


def run(name, server, args, ancestors=None, expect_ok=True, expect=None):
    """Run main() against `server`; `expect` maps output names to contents."""
    def fake_get(url):
        if url in server:
            return 200, copy.deepcopy(server[url])
        return 404, None

    fat.get = fake_get
    with tempfile.TemporaryDirectory() as d:
        argv = ["find-artifact-task.py"]
        outputs = {"task": os.path.join(d, "task"), "gecko": os.path.join(d, "gecko"),
                   "comm": os.path.join(d, "comm")}
        for a in args:
            argv.append(a.format(ancestors=os.path.join(d, "ancestors"), **outputs))
        if ancestors is not None:
            with open(os.path.join(d, "ancestors"), "w", encoding="utf-8") as f:
                f.write("".join(r + "\n" for r in ancestors))
        old_argv, sys.argv = sys.argv, argv
        out = io.StringIO()
        code = 0
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                fat.main()
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else 1
        finally:
            sys.argv = old_argv
        written = {}
        for key, path in outputs.items():
            if os.path.exists(path):
                with open(path, encoding="utf-8") as f:
                    written[key] = f.read().strip()
    problems = []
    if expect_ok and code != 0:
        problems.append("exit status %s, expected 0" % code)
    if not expect_ok and code == 0:
        problems.append("exit status 0, expected a failure")
    if not expect_ok and written:
        problems.append("wrote %s although it failed" % sorted(written))
    for key, value in (expect or {}).items():
        if written.get(key) != value:
            problems.append("%s is %r, expected %r" % (key, written.get(key), value))
    if problems:
        failures.append(name)
        print("FAILED: %s: %s" % (name, "; ".join(problems)))
        print("  " + out.getvalue().replace("\n", "\n  "))
    else:
        print("ok: %s" % name)


TRUNK = ["--trunk-ancestors", "{ancestors}", "--version", VERSION,
         "--output", "{task}", "--gecko-output", "{gecko}", "--comm-output", "{comm}"]
CHAIN = [BASE, PARENT, OLDER]


def changed(server, url, update=None, delete=None):
    s = copy.deepcopy(server)
    if delete:
        del s[url]
    else:
        update(s[url])
    return s


def env_set(key, value):
    return lambda task: task["payload"]["env"].__setitem__(key, value)


def env_del(key):
    return lambda task: task["payload"]["env"].pop(key)


T = trunk_server()
TASK_URL = "%s/api/queue/v1/task/TPARENT" % ROOT
TARGET_URL = TASK_URL + "/artifacts/public/build/target.json"

# Trunk mode: what must be accepted.
run("trunk: the base has no build, its parent's build is taken",
    T, TRUNK, CHAIN, True, {"task": "TPARENT", "gecko": GECKO_GIT, "comm": PARENT})
run("trunk: the base's own build is taken when it has one",
    T, TRUNK, [PARENT, OLDER], True, {"task": "TPARENT", "comm": PARENT})
run("trunk: a given task that is the one found is accepted",
    T, TRUNK + ["--task", "TPARENT"], CHAIN, True, {"task": "TPARENT"})

# Trunk mode: what must be refused.
run("trunk: no commit in the list has a build", T, TRUNK, [BASE, "f" * 40], False)
run("trunk: an empty list of commits", T, TRUNK, [], False)
run("trunk: a given task that is not the one found", T, TRUNK + ["--task", "TOLDER"], CHAIN, False)
run("trunk: the build is not the shippable linux64 build",
    changed(T, TASK_URL, lambda t: t["metadata"].__setitem__("name", "build-linux64/debug")),
    TRUNK, CHAIN, False)
run("trunk: the build is of another branch (MH_BRANCH)",
    changed(T, TASK_URL, env_set("MH_BRANCH", "comm-beta")), TRUNK, CHAIN, False)
run("trunk: the build's Firefox is not mozilla-central",
    changed(T, TASK_URL, env_set("GECKO_HEAD_REPOSITORY", "https://hg.mozilla.org/releases/mozilla-beta")),
    TRUNK, CHAIN, False)
run("trunk: the task names no Firefox revision",
    changed(T, TASK_URL, env_del("GECKO_HEAD_REV")), TRUNK, CHAIN, False)
run("trunk: Lando has no commit for the Firefox revision",
    changed(T, "%s/%s" % (fat.LANDO, GECKO_HG), delete=True), TRUNK, CHAIN, False)
run("trunk: Lando answers for another revision",
    changed(T, "%s/%s" % (fat.LANDO, GECKO_HG), lambda b: b.__setitem__("hg_hash", "9" * 40)),
    TRUNK, CHAIN, False)
run("trunk: Lando answers with something that is not a commit",
    changed(T, "%s/%s" % (fat.LANDO, GECKO_HG), lambda b: b.__setitem__("git_hash", "main")),
    TRUNK, CHAIN, False)
run("trunk: the test archive is missing",
    changed(T, TASK_URL + "/artifacts",
            lambda b: b.__setitem__("artifacts", [{"name": fat.NEEDED[0]}])),
    TRUNK, CHAIN, False)
run("trunk: target.json is missing", changed(T, TARGET_URL, delete=True), TRUNK, CHAIN, False)
run("trunk: the build has another version",
    changed(T, TARGET_URL, lambda b: b.__setitem__("moz_app_version", "163.0a1")),
    TRUNK, CHAIN, False)
run("trunk: target.json and the task name different comm revisions",
    changed(T, TARGET_URL, lambda b: b.__setitem__("moz_source_stamp", "9" * 40)),
    TRUNK, CHAIN, False)
run("trunk: --trunk-ancestors together with --comm-tag",
    T, TRUNK + ["--comm-tag", PIN_TAG], CHAIN, False)
run("trunk: --trunk-ancestors without --gecko-output",
    T, TRUNK[:-4] + ["--comm-output", "{comm}"], CHAIN, False)

# Release mode: unchanged behaviour.
R = release_server()
PIN_URL = "%s/api/queue/v1/task/TPIN" % ROOT
RELEASE = ["--comm-rev", PIN_GIT, "--comm-tag", PIN_TAG, "--gecko-rev", PIN_GECKO,
           "--version", "161.0", "--task", "TPIN", "--output", "{task}"]
run("release: the pinned task is accepted", R, RELEASE, None, True, {"task": "TPIN"})
run("release: the task's Firefox revision is not the pinned one",
    changed(R, PIN_URL, env_set("GECKO_HEAD_REV", "4" * 40)), RELEASE, None, False)
run("release: the task's comm revision is not the pinned one",
    changed(R, PIN_URL, env_set("COMM_HEAD_REV", "4" * 40)), RELEASE, None, False)
run("release: the build has another version",
    changed(R, PIN_URL + "/artifacts/public/build/target.json",
            lambda b: b.__setitem__("moz_app_version", "160.0")), RELEASE, None, False)
run("release: --comm-tag is required without --trunk-ancestors",
    R, [a for a in RELEASE if a != "--comm-tag" and a != PIN_TAG], None, False)

if failures:
    print("test-find-artifact-task: %d cases FAILED: %s" % (len(failures), ", ".join(failures)))
    sys.exit(1)
print("test-find-artifact-task: all cases behave as stated")
