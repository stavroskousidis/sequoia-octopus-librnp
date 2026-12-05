#!/usr/bin/env python3
"""D1c2 probe: which Taskcluster builds of comm-central fit upstream main."""
import json, subprocess, sys, urllib.request, urllib.error
ROOT = "https://firefox-ci-tc.services.mozilla.com"
def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "pqc-octopus-ci"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, None
    except Exception as e:
        return str(e), None
def show(task):
    s, d = get("%s/api/queue/v1/task/%s" % (ROOT, task))
    if s != 200: print("    task", task, s); return
    env = d.get("payload", {}).get("env", {})
    print("    task %s name=%s created=%s" % (task, d["metadata"]["name"], d["created"]))
    for k in sorted(env):
        if k.startswith(("COMM_", "GECKO_")) or k in ("MH_BRANCH", "MOZ_BUILD_DATE", "MOZ_SOURCE_REPO"):
            print("      env %s=%s" % (k, env[k]))
    s, t = get("%s/api/queue/v1/task/%s/artifacts/public/build/target.json" % (ROOT, task))
    if s == 200:
        print("      target.json", {k: t.get(k) for k in ("moz_app_version", "buildid", "moz_source_repo", "moz_source_stamp")})
    else:
        print("      target.json", s)
    s, a = get("%s/api/queue/v1/task/%s/artifacts" % (ROOT, task))
    if s == 200:
        names = [x["name"] for x in a.get("artifacts", [])]
        print("      artifacts:", [n for n in names if n.startswith("public/build/target")][:12])
for ns in ("comm.v2", "comm.v2.comm-central", "comm.v2.comm-central.latest", "comm.v2.comm-central.shippable", "comm.v2.comm-central.nightly", "comm.v2.comm-central.revision"):
    s, b = get("%s/api/index/v1/namespaces/%s" % (ROOT, ns))
    print("namespaces", ns, s, [n["name"] for n in (b or {}).get("namespaces", [])][:40])
    s, b = get("%s/api/index/v1/tasks/%s" % (ROOT, ns))
    print("tasks", ns, s, [n["namespace"] for n in (b or {}).get("tasks", [])][:40])
for ns in ("comm.v2.comm-central.latest.thunderbird.linux64-opt",
           "comm.v2.comm-central.shippable.latest.thunderbird.linux64-opt",
           "comm.v2.comm-central.nightly.latest.thunderbird.linux64-opt",
           "comm.v2.comm-central.latest.thunderbird.linux64-shippable-opt"):
    s, b = get("%s/api/index/v1/task/%s" % (ROOT, ns))
    print("index", ns, s)
    if s == 200: show(b["taskId"])
revs = sys.argv[1:]
for rev in revs:
    for tree in ("comm-central", "comm-central.shippable"):
        ns = "comm.v2.%s.revision.%s.thunderbird.linux64-opt" % (tree, rev)
        s, b = get("%s/api/index/v1/task/%s" % (ROOT, ns))
        print("index", ns, s)
        if s == 200: show(b["taskId"])
    s, b = get("%s/api/index/v1/namespaces/comm.v2.comm-central.revision.%s" % (ROOT, rev))
    if s == 200: print("  sub", [n["name"] for n in b.get("namespaces", [])])
