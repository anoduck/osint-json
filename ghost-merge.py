#!/usr/bin/env python3
"""
ghost_merge.py — merge one GHOST OSINT CRM export into another.

Use this when you already have GHOST-format JSON produced directly (for example
by the AI prompt) and want to fold it into an existing project without going
through the bundle format / predicate registry.

What it does:
  * takes the template export as the envelope (projects, modelOptions, cases);
  * renumbers every incoming person / business / wallet / relationship / case id
    above the template's current maximum so nothing collides;
  * rewrites all internal references (relationship source/target ids,
    employees[].person_id, owner_person_id, owner_business_id, case_id);
  * forces project_id to the template's project id;
  * ignores the incoming "projects" block (it is usually a synthetic id like
    "***REMOVED***-***REMOVED***-001" that cannot exist in GHOST's integer-id schema);
  * prints a summary to stderr.

Usage:
    python3 ghost_merge.py data.json --template export.json > import.json
    python3 ghost_merge.py data.json --template export.json --project 2 > import.json

Write to a NEW file with `>` (not `>>`, which appends and creates a second JSON
document in the same file).
"""

import argparse
import copy
import json
import sys
from datetime import datetime, timezone

COLLECTIONS = (
    "people", "businesses", "cryptoWallets", "relationships",
    "properties", "assets", "transactions", "wirelessNetworks",
    "osintRecords", "tools", "todos", "customFields", "cases",
    "travelHistory",
)


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def warn(msg):
    print(f"warning: {msg}", file=sys.stderr)


def max_id(rows):
    return max((r.get("id") for r in rows if isinstance(r.get("id"), int)), default=0)


def merge(src, template, project_id=None):
    out = copy.deepcopy(template)
    odata = out.setdefault("data", {})
    sdata = src.get("data", {})

    # --- target project -----------------------------------------------------
    if project_id is None:
        projs = odata.get("projects") or []
        project_id = projs[0]["id"] if projs else 2
    src_proj = (sdata.get("projects") or [{}])[0].get("id")
    if src_proj is not None and src_proj != project_id:
        warn(f"source project id {src_proj!r} will be rewritten to {project_id!r}")

    for k in COLLECTIONS:
        odata.setdefault(k, [])

    # --- id maps ------------------------------------------------------------
    id_map = {}
    for coll, key in (("people", "person"), ("businesses", "business"),
                      ("cryptoWallets", "wallet"), ("cases", "case")):
        nxt = max_id(odata.get(coll, [])) + 1
        mapping = {}
        for row in sdata.get(coll, []) or []:
            old = row.get("id")
            new = nxt
            nxt += 1
            mapping[old] = new
        id_map[key] = mapping

    def remap(kind, old):
        m = id_map.get(kind, {})
        if old is None:
            return None
        if old in m:
            return m[old]
        if old in m.values():
            return old          # already a target-side id
        warn(f"{kind} reference {old!r} has no match in the incoming data; kept as-is")
        return old

    # --- cases --------------------------------------------------------------
    for c in sdata.get("cases", []) or []:
        c = copy.deepcopy(c)
        c["id"] = id_map["case"][c.get("id")]
        c["project_id"] = project_id
        odata["cases"].append(c)

    # --- people -------------------------------------------------------------
    for p in sdata.get("people", []) or []:
        p = copy.deepcopy(p)
        p["id"] = id_map["person"][p.get("id")]
        p["project_id"] = project_id
        if p.get("case_id") is not None:
            p["case_id"] = remap("case", p["case_id"])
        # attachments / connections reference other tables; drop unresolved ones
        p["connections"] = []
        odata["people"].append(p)

    # --- businesses ---------------------------------------------------------
    for b in sdata.get("businesses", []) or []:
        b = copy.deepcopy(b)
        b["id"] = id_map["business"][b.get("id")]
        b["project_id"] = project_id
        if b.get("owner_person_id") is not None:
            b["owner_person_id"] = remap("person", b["owner_person_id"])
        if b.get("owner_business_id") is not None:
            b["owner_business_id"] = remap("business", b["owner_business_id"])
        if b.get("case_id") is not None:
            b["case_id"] = remap("case", b["case_id"])
        for emp in b.get("employees") or []:
            if emp.get("person_id") is not None:
                emp["person_id"] = remap("person", emp["person_id"])
        odata["businesses"].append(b)

    # --- wallets ------------------------------------------------------------
    for w in sdata.get("cryptoWallets", []) or []:
        w = copy.deepcopy(w)
        w["id"] = id_map["wallet"][w.get("id")]
        if "project_id" in w:
            w["project_id"] = project_id
        odata["cryptoWallets"].append(w)

    # --- relationships ------------------------------------------------------
    for r in sdata.get("relationships", []) or []:
        r = copy.deepcopy(r)
        r["id"] = max_id(odata["relationships"]) + 1
        r["project_id"] = project_id
        r["source_id"] = remap(r.get("source_type", ""), r.get("source_id"))
        r["target_id"] = remap(r.get("target_type", ""), r.get("target_id"))
        if r.get("case_id") is not None:
            r["case_id"] = remap("case", r["case_id"])
        odata["relationships"].append(r)

    return out


def summarise(out):
    d = out["data"]
    for k in ("people", "businesses", "relationships", "cases"):
        print(f"{k}: {len(d.get(k, []))}", file=sys.stderr)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("source", help="GHOST-format export to merge in")
    ap.add_argument("--template", required=True, help="existing export to merge into")
    ap.add_argument("--project", type=int, help="target project id (default: template's)")
    args = ap.parse_args()

    with open(args.source) as f:
        src = json.load(f)
    with open(args.template) as f:
        template = json.load(f)

    if "data" not in src or "schema_version" in src:
        raise SystemExit("source does not look like a GHOST export (expected a top-level 'data' object); "
                         "for an investi***REMOVED***tion bundle use ghost_adapter.py to-ghost")

    out = merge(src, template, args.project)
    json.dump(out, sys.stdout, indent=2)
    print()
    summarise(out)


if __name__ == "__main__":
    main()
