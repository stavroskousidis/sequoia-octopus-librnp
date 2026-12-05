#!/usr/bin/env python3
"""Find and check the Taskcluster build that an artifact build of the pinned
Thunderbird, or of a commit of Thunderbird's `main`, downloads.

Usage: find-artifact-task.py --comm-rev <git commit of comm> \
           --comm-tag <release tag> --gecko-rev <GECKO_HEAD_REV> \
           --version <application version> [--task <task id>] \
           [--output <file>]
       find-artifact-task.py --trunk-ancestors <file> \
           --version <application version> [--task <task id>] \
           --output <file> --gecko-output <file> --comm-output <file>

An artifact build of Thunderbird (`ac_add_options --enable-artifact-builds`)
compiles nothing: it downloads Mozilla's own Linux build and the matching
test archive and installs them into the object directory.  From a git clone
`mach` cannot always find that build by itself, so the workflow names the
task with MOZ_ARTIFACT_TASK.  This script

  * with --task: checks that the task is the shippable linux64 build of the
    pinned source, and fails otherwise;
  * without --task: looks the task up in the Taskcluster index, by the git
    commit and by the Mercurial revision of the release tag, prints what it
    finds, and applies the same checks.

The checks: the task has the two artifacts an artifact build needs
(`public/build/target.tar.xz`, `public/build/target.common.tests.tar.zst`);
its `target.json` reports the expected application version; and, where the
task definition names them, its Firefox revision is the GECKO_HEAD_REV of
the pinned tag's `.gecko_rev.yml` and its comm revision is the pinned
commit or the Mercurial revision of the release tag.

With --trunk-ancestors (Thunderbird's `main`, whose `.gecko_rev.yml`
pins no Firefox revision): the file lists git commits of
thunderbird/thunderbird-desktop `main`, newest first, beginning with the
commit a branch is based on.  The script takes the shippable linux64 build
of comm-central of the first commit in the list that has one (the Taskcluster
index files comm-central builds under the git commit; commits marked
DONTBUILD have none), and applies the same checks, except that the Firefox
revision comes from the task: it must be a revision of mozilla-central,
which Mozilla's Lando service maps to the commit of mozilla-firefox/firefox
that the job checks out.  The commit whose build was taken is written to
--comm-output, the Firefox commit to --gecko-output.  With --task, the task
found must be that task.

Read-only access to public services of Mozilla.  Only the Python standard
library is used.  With --output, the task id is written to that file.
"""
import argparse
import json
import sys
import urllib.error
import urllib.request

ROOT = "https://firefox-ci-tc.services.mozilla.com"
HG = "https://hg.mozilla.org/releases/comm-release"
LANDO = "https://lando.moz.tools/api/hg2git/firefox"
NEEDED = ("public/build/target.tar.xz", "public/build/target.common.tests.tar.zst")


def get(url):
    """Return (status, parsed JSON or None)."""
    req = urllib.request.Request(url, headers={"User-Agent": "pqc-octopus-ci"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, json.load(resp)
    except urllib.error.HTTPError as e:
        return e.code, None
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        print("  %s: %s" % (url, e))
        return 0, None


def index_task(rev):
    for tree in ("comm-release.shippable", "comm-release"):
        ns = "comm.v2.%s.revision.%s.thunderbird.linux64-opt" % (tree, rev)
        status, body = get("%s/api/index/v1/task/%s" % (ROOT, ns))
        print("  index %s: HTTP %s" % (ns, status))
        if status == 200 and body and "taskId" in body:
            return body["taskId"]
    return None


def hints(args):
    """Nothing was found: print what could help a person to find the task."""
    print("For information, the newest shippable linux64 build of comm-release:")
    ns = "comm.v2.comm-release.shippable.latest.thunderbird.linux64-opt"
    status, body = get("%s/api/index/v1/task/%s" % (ROOT, ns))
    print("  index %s: HTTP %s" % (ns, status))
    if status == 200 and body and "taskId" in body:
        print("  task %s" % body["taskId"])
        for problem in check(body["taskId"], args, None):
            print("  differs from the pin: %s" % problem)
    for url in ("https://archive.mozilla.org/pub/thunderbird/candidates/%s-candidates/" % args.version,
                "https://archive.mozilla.org/pub/thunderbird/releases/%s/linux-x86_64/en-US/" % args.version):
        req = urllib.request.Request(url, headers={"User-Agent": "pqc-octopus-ci"})
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                print("  %s: HTTP %s" % (url, resp.status))
        except (urllib.error.URLError, TimeoutError) as e:
            print("  %s: %s" % (url, e))


def hg_revision(tag):
    status, body = get("%s/json-rev/%s" % (HG, tag))
    print("  %s/json-rev/%s: HTTP %s" % (HG, tag, status))
    if status == 200 and body:
        return body.get("node")
    return None


def artifacts(task):
    names, token = [], None
    while True:
        url = "%s/api/queue/v1/task/%s/artifacts" % (ROOT, task)
        if token:
            url += "?continuationToken=" + token
        status, body = get(url)
        if status != 200 or body is None:
            raise SystemExit("task %s: listing artifacts gave HTTP %s" % (task, status))
        names += [a["name"] for a in body.get("artifacts", [])]
        token = body.get("continuationToken")
        if not token:
            return names


def trunk_task(rev):
    ns = "comm.v2.comm-central.shippable.revision.%s.thunderbird.linux64-opt" % rev
    status, body = get("%s/api/index/v1/task/%s" % (ROOT, ns))
    print("  index %s: HTTP %s" % (ns, status))
    if status == 200 and body and "taskId" in body:
        return body["taskId"]
    return None


def hg2git(hg_rev):
    """The commit of mozilla-firefox/firefox for a mozilla-central revision."""
    status, body = get("%s/%s" % (LANDO, hg_rev))
    print("  %s/%s: HTTP %s" % (LANDO, hg_rev, status))
    if status == 200 and body:
        sha = body.get("git_hash") or ""
        if len(sha) == 40 and all(c in "0123456789abcdef" for c in sha) \
                and body.get("hg_hash") == hg_rev:
            return sha
    return None


def check(task, args, hg_rev):
    """Print what the task is; return a list of reasons why it is wrong."""
    problems = []
    status, definition = get("%s/api/queue/v1/task/%s" % (ROOT, task))
    if status != 200 or definition is None:
        return ["task %s: HTTP %s" % (task, status)]
    meta = definition.get("metadata", {})
    env = definition.get("payload", {}).get("env", {})
    print("  name:     %s" % meta.get("name"))
    print("  created:  %s" % definition.get("created"))
    print("  expires:  %s" % definition.get("expires"))
    for key in sorted(env):
        if key.startswith(("COMM_", "GECKO_")) or key in ("MH_BRANCH", "MOZ_BUILD_DATE"):
            print("  env %s=%s" % (key, env[key]))

    if "linux64-shippable/opt" not in str(meta.get("name")):
        problems.append("task name %r is not the shippable linux64 build" % meta.get("name"))

    gecko = env.get("GECKO_HEAD_REV")
    comm = env.get("COMM_HEAD_REV")
    if args.trunk_ancestors:
        # main: the index entry names the comm commit; the Firefox revision
        # is whatever mozilla-central revision the build used.
        if env.get("MH_BRANCH") != "comm-central":
            problems.append("MH_BRANCH is %r, not comm-central" % env.get("MH_BRANCH"))
        if env.get("GECKO_HEAD_REPOSITORY") != "https://hg.mozilla.org/mozilla-central":
            problems.append("GECKO_HEAD_REPOSITORY is %r, not mozilla-central"
                            % env.get("GECKO_HEAD_REPOSITORY"))
        if gecko is None:
            problems.append("the task definition names no GECKO_HEAD_REV")
        else:
            args.gecko_git = hg2git(gecko)
            print("  Firefox commit of GECKO_HEAD_REV %s: %s" % (gecko, args.gecko_git))
            if args.gecko_git is None:
                problems.append("GECKO_HEAD_REV %s has no commit of mozilla-firefox/firefox" % gecko)
    else:
        if gecko is not None and gecko != args.gecko_rev:
            problems.append("GECKO_HEAD_REV is %s, .gecko_rev.yml says %s" % (gecko, args.gecko_rev))
        accepted = [r for r in (args.comm_rev, hg_rev) if r]
        if comm is not None and comm not in accepted:
            problems.append("COMM_HEAD_REV is %s, expected one of %s" % (comm, accepted))
        if gecko is None or comm is None:
            print("  note: the task definition does not name both revisions; "
                  "only version and build id identify the build")

    names = artifacts(task)
    for name in NEEDED:
        present = name in names
        print("  artifact %s: %s" % (name, "present" if present else "MISSING"))
        if not present:
            problems.append("artifact %s is missing" % name)

    status, target = get("%s/api/queue/v1/task/%s/artifacts/public/build/target.json" % (ROOT, task))
    if status == 200 and target:
        for key in ("moz_app_version", "buildid", "moz_source_repo", "moz_source_stamp"):
            print("  target.json %s: %s" % (key, target.get(key)))
        if target.get("moz_app_version") != args.version:
            problems.append("target.json has version %s, expected %s"
                            % (target.get("moz_app_version"), args.version))
        if args.trunk_ancestors and comm is not None and target.get("moz_source_stamp") != comm:
            problems.append("target.json has source stamp %s, the task COMM_HEAD_REV %s"
                            % (target.get("moz_source_stamp"), comm))
    else:
        problems.append("target.json: HTTP %s" % status)
    return problems


def main_trunk(args):
    with open(args.trunk_ancestors, encoding="utf-8") as f:
        revs = [line.split()[0] for line in f if line.strip()]
    if not revs:
        raise SystemExit("%s lists no commit" % args.trunk_ancestors)
    print("Looking up comm-central builds, from %s (the base) backwards:" % revs[0])
    task = comm_build = None
    for rev in revs:
        task = trunk_task(rev)
        if task:
            comm_build = rev
            break
    if not task:
        raise SystemExit("no shippable linux64 build of comm-central for the %d commits from %s"
                         % (len(revs), revs[0]))
    print("Task found: %s, the build of %s (%d commit(s) before the base)"
          % (task, comm_build, revs.index(comm_build)))
    problems = []
    if args.task and args.task != task:
        problems.append("task %s was given, the index has %s" % (args.task, task))
    print("Task %s:" % task)
    problems += check(task, args, None)
    if problems:
        for problem in problems:
            print("WRONG: %s" % problem)
        sys.exit(1)
    print("Task %s is the build of comm-central %s with Firefox %s." % (task, comm_build, args.gecko_git))
    for path, value in ((args.output, task), (args.gecko_output, args.gecko_git),
                        (args.comm_output, comm_build)):
        with open(path, "w", encoding="utf-8") as f:
            f.write(value + "\n")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--comm-rev")
    p.add_argument("--comm-tag")
    p.add_argument("--gecko-rev")
    p.add_argument("--version", required=True)
    p.add_argument("--task", default="")
    p.add_argument("--output")
    p.add_argument("--trunk-ancestors")
    p.add_argument("--gecko-output")
    p.add_argument("--comm-output")
    args = p.parse_args()
    args.gecko_git = None

    if args.trunk_ancestors:
        if not (args.output and args.gecko_output and args.comm_output):
            p.error("--trunk-ancestors needs --output, --gecko-output and --comm-output")
        if args.comm_rev or args.comm_tag or args.gecko_rev:
            p.error("--trunk-ancestors takes no --comm-rev, --comm-tag or --gecko-rev")
        main_trunk(args)
        return
    if not (args.comm_rev and args.comm_tag and args.gecko_rev):
        p.error("--comm-rev, --comm-tag and --gecko-rev are required without --trunk-ancestors")

    print("Mercurial revision of %s:" % args.comm_tag)
    hg_rev = hg_revision(args.comm_tag)
    print("  %s" % hg_rev)

    task = args.task
    if task:
        print("Task given: %s" % task)
    else:
        print("Looking the task up in the index:")
        for rev in (args.comm_rev, hg_rev):
            if rev:
                task = index_task(rev)
                if task:
                    break
        if not task:
            hints(args)
            raise SystemExit("no task found for %s (%s)" % (args.comm_tag, args.comm_rev))
        print("Task found: %s" % task)

    print("Task %s:" % task)
    problems = check(task, args, hg_rev)
    if problems:
        for problem in problems:
            print("WRONG: %s" % problem)
        sys.exit(1)
    print("Task %s is the build of %s." % (task, args.comm_tag))
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(task + "\n")


if __name__ == "__main__":
    main()
