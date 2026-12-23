#!/usr/bin/env python3
"""
ghost_adapter.py — convert between GHOST OSINT CRM project exports and
investi***REMOVED***tion bundles, driven entirely by the predicate registry.

The registry JSON (registry_version 1.1) is the single source of truth for:
  * every predicate, its inverse, whether it is symmetric;
  * how each GHOST connection_type maps to a predicate, including direction
    fixes, note-based narrowing rules, identifier-type maps, location types,
    and fallbacks (registry["adapters"]["ghost"]).

Nothing in this file lists GHOST values. When GHOST adds, renames or retires
an option value, edit registry.json only — this script picks it up.

Usage:
    python ghost_adapter.py to-bundle  export.json --registry registry.json
    python ghost_adapter.py to-bundle  export.json --registry registry.json --project 2
    python ghost_adapter.py to-ghost   bundle.json --registry registry.json \\
                                       [--template export.json] [--project 2]

--registry defaults to $GHOST_REGISTRY, else ./predicate-registry.json, else
./registry.json, else the directory holding this script.
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone

REGISTRY_FILENAMES = ("predicate-registry.json", "registry.json")


def warn(msg):
    print(f"warning: {msg}", file=sys.stderr)


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

class Registry:
    def __init__(self, path):
        with open(path) as f:
            self.raw = json.load(f)
        self.path = path
        self.predicates = self.raw["predicates"]
        self.ghost = self.raw.get("adapters", {}).get("ghost", {})
        if not self.ghost:
            raise SystemExit(f"{path}: no adapters.ghost block; nothing to drive the adapter")

        # inverse name -> forward predicate name (only for directional predicates)
        self.inverse_to_forward = {}
        for name, p in self.predicates.items():
            if not p.get("symmetric") and p.get("inverse") and p["inverse"] != name:
                self.inverse_to_forward[p["inverse"]] = name

        self.symmetric = {n for n, p in self.predicates.items() if p.get("symmetric")}

        # ghost connection_type -> {predicate, review}
        self.connection_types = {
            k.lower(): v for k, v in self.ghost.get("connection_types", {}).items()}

        # Outbound: bundle predicate -> (ghost_type, swap?)
        # Exact predicate match first; otherwise the ghost type whose predicate is
        # the inverse of this predicate, which means endpoints must be swapped.
        self.pred_to_ghost = {}
        for gtype, spec in self.connection_types.items():
            pred = spec["predicate"]
            if pred in self.predicates and pred not in self.pred_to_ghost:
                self.pred_to_ghost[pred] = (gtype, False)
        for gtype, spec in self.connection_types.items():
            pred = spec["predicate"]
            fwd = self.inverse_to_forward.get(pred)
            if fwd and fwd not in self.pred_to_ghost:
                self.pred_to_ghost[fwd] = (gtype, True)

        self.direction_fixes = self.ghost.get("direction_fixes", [])
        self.note_rules = self.ghost.get("note_rules", [])
        self.ident_in = {k.lower(): v for k, v in self.ghost.get("identifier_in", {}).items()}
        self.ident_out = self.ghost.get("identifier_out", {})
        self.location_types = set(self.ghost.get("location_types", []))
        self.entity_tables = self.ghost.get("entity_tables", {})
        self.fallback = self.ghost.get("fallback", {})

    def canonical(self, pred, frm, to):
        if pred in self.inverse_to_forward:
            return self.inverse_to_forward[pred], to, frm
        return pred, frm, to

    def edge_key(self, pred, frm, to):
        pred, frm, to = self.canonical(pred, frm, to)
        if pred in self.symmetric:
            return (pred, tuple(sorted((frm, to))))
        return (pred, frm, to)

    def ghost_map(self, gtype):
        spec = self.connection_types.get(gtype)
        if spec:
            return spec["predicate"], bool(spec.get("review"))
        fb = self.fallback.get("unknown_connection_type", {})
        return fb.get("predicate", "related_to"), bool(fb.get("review", True))

    def direction_fix(self, gtype, source_type):
        for fx in self.direction_fixes:
            if fx.get("ghost_type", "").lower() == gtype and \
               fx.get("when_source_type", "").lower() == str(source_type).lower():
                return bool(fx.get("reverse"))
        return False

    def apply_note_rules(self, gtype, note, pred, review):
        low = (note or "").lower()
        for rule in self.note_rules:
            if gtype not in [t.lower() for t in rule.get("when_ghost_types", [])]:
                continue
            if any(n in low for n in rule.get("contains", [])):
                return (rule["predicate"], bool(rule.get("review", False)),
                        bool(rule.get("reverse", False)))
        return pred, review, False

    def check_drift(self, export):
        """Compare registry GHOST values with the live option values in an export."""
        opts = export.get("data", {}).get("modelOptions", [])
        live = {o["option_value"].lower() for o in opts
                if o.get("model_type") == "connection_type"}
        if not live:
            return
        known = set(self.connection_types)
        for v in sorted(live - known):
            warn(f"GHOST connection_type {v!r} is live but not in the registry; "
                 f"rows using it will import as the fallback predicate")
        for v in sorted(known - live):
            warn(f"registry lists GHOST connection_type {v!r}, which is not among "
                 f"this export's live option values")


# ---------------------------------------------------------------------------
# GHOST -> bundle
# ---------------------------------------------------------------------------

def ghost_person_to_entity(p, project_id, reg):
    ent = {
        "id": f"person:{project_id}-{p['id']}",
        "type": "person",
        "name": " ".join(x for x in [p.get("first_name"), p.get("last_name")] if x) or f"person {p['id']}",
    }
    for src, dst in (("first_name", "first_name"), ("patronymic", "patronymic"), ("last_name", "last_name")):
        if p.get(src):
            ent[dst] = p[src]
    if p.get("aliases"):
        ent["aliases"] = list(p["aliases"])
    if p.get("date_of_birth"):
        ent["birth_date"] = p["date_of_birth"]

    ids = []
    for od in p.get("osint_data") or []:
        kind = reg.ident_in.get(str(od.get("type", "")).strip().lower())
        if not kind:
            warn(f"person {p['id']}: osint_data type {od.get('type')!r} not in registry; skipped")
            continue
        item = {"kind": kind, "value": str(od.get("value", "")).strip()}
        if kind == "username" and od.get("platform"):
            item["platform"] = od["platform"]
        if od.get("notes"):
            item["notes"] = od["notes"]
        ids.append(item)
    if ids:
        ent["identifiers"] = ids

    addrs = []
    for loc in p.get("locations") or []:
        a = {}
        ltype = loc.get("type") or "other"
        a["kind"] = ltype if ltype in reg.location_types else "other"
        for src, dst in (("label", "label"), ("address", "line"), ("city", "city"),
                         ("state", "region"), ("postal_code", "postal_code"),
                         ("country", "country"), ("notes", "notes")):
            if loc.get(src):
                a[dst] = loc[src]
        for k in ("latitude", "longitude"):
            if loc.get(k) is not None:
                a[k] = loc[k]
        addrs.append(a)
    if addrs:
        ent["addresses"] = addrs

    if p.get("notes"):
        ent["notes"] = p["notes"]

    custom = {"ghost_person_id": f"{p.get('project_id')}:{p['id']}"}
    for k in ("category", "status", "crm_status", "profile_picture_url", "case_id",
              "case_name", "created_at", "updated_at"):
        v = p.get(k)
        if v not in (None, "", []):
            custom[f"ghost_{k}"] = v
    if p.get("custom_fields"):
        custom["ghost_custom_fields"] = p["custom_fields"]
    ent["custom"] = custom
    return ent


def ghost_business_to_entity(b, project_id):
    ent = {"id": f"org:{project_id}-{b['id']}", "type": "org",
           "name": b.get("name") or f"business {b['id']}"}
    ids = []
    if b.get("registration_number"):
        ids.append({"kind": "registration_number", "value": str(b["registration_number"])})
    if b.get("email"):
        ids.append({"kind": "email", "value": b["email"]})
    if b.get("phone"):
        ids.append({"kind": "phone", "value": b["phone"]})
    if b.get("website"):
        ids.append({"kind": "url", "value": b["website"]})
    if ids:
        ent["identifiers"] = ids

    a = {}
    for src, dst in (("address", "line"), ("city", "city"), ("state", "region"),
                     ("postal_code", "postal_code"), ("country", "country")):
        if b.get(src):
            a[dst] = b[src]
    for k in ("latitude", "longitude"):
        if b.get(k) is not None:
            a[k] = b[k]
    if a:
        ent["addresses"] = [a]

    if b.get("notes"):
        ent["notes"] = b["notes"]

    custom = {"ghost_business_id": f"{b.get('project_id')}:{b['id']}"}
    for k in ("type", "industry", "status", "owner_person_id", "owner_business_id",
              "registration_date", "created_at", "updated_at", "case_id"):
        if b.get(k) not in (None, ""):
            custom[f"ghost_{k}"] = b[k]
    ent["custom"] = custom
    return ent


def bundle_from_ghost(export, reg, project_id=None):
    reg.check_drift(export)
    data = export.get("data", {})
    if project_id is None:
        projs = data.get("projects") or []
        if len(projs) != 1:
            raise SystemExit("export holds multiple projects; pass --project <id>")
        project_id = projs[0]["id"]

    entities = []
    id_by_ghost = {}
    for gh_type, spec in reg.entity_tables.items():
        table = spec.get("table")
        if gh_type == "person":
            for p in data.get(table, []):
                if p.get("project_id") != project_id:
                    continue
                ent = ghost_person_to_entity(p, project_id, reg)
                entities.append(ent)
                id_by_ghost[("person", p["id"])] = ent["id"]
        elif gh_type == "org":
            for b in data.get(table, []):
                if b.get("project_id") != project_id:
                    continue
                ent = ghost_business_to_entity(b, project_id)
                entities.append(ent)
                id_by_ghost[("business", b["id"])] = ent["id"]
        elif gh_type == "wallet":
            for w in data.get(table, []):
                if w.get("project_id") not in (None, project_id):
                    continue
                wid = w.get("id")
                name = w.get("address") or w.get("label") or w.get("name") or f"wallet {wid}"
                ent = {"id": f"wallet:{project_id}-{wid}", "type": "wallet", "name": name,
                       "custom": {"ghost_wallet_id": f"{project_id}:{wid}"}}
                entities.append(ent)
                id_by_ghost[("wallet", wid)] = ent["id"]

    employee_meta = {}
    for b in data.get("businesses", []):
        for emp in b.get("employees") or []:
            if emp.get("person_id"):
                bits = [x for x in (emp.get("role"), emp.get("department"),
                                    "decision maker" if emp.get("is_decision_maker") else None,
                                    emp.get("notes")) if x]
                if bits:
                    employee_meta[(b["id"], emp["person_id"])] = "; ".join(bits)

    norm = {spec.get("ghost_type", gh): gh for gh, spec in reg.entity_tables.items()}
    norm.update({"crypto_wallet": "wallet"})

    # Collapse GHOST's mirrored rows (same unordered pair, same connection type).
    rows, mirror_of, pair_seen = [], {}, {}
    for r in data.get("relationships", []):
        if r.get("project_id") != project_id:
            continue
        st, sid = r.get("source_type"), r.get("source_id")
        tt, tid = r.get("target_type"), r.get("target_id")
        pair = tuple(sorted(((norm.get(st, st), sid), (norm.get(tt, tt), tid))))
        rtype = str(r.get("relationship_type") or "").strip().lower()
        mk = (rtype, pair)
        if mk in pair_seen:
            mirror_of.setdefault(pair_seen[mk]["id"], []).append(r)
            continue
        pair_seen[mk] = r
        rows.append(r)

    relations, seen = [], {}
    for r in rows:
        st, sid = r.get("source_type"), r.get("source_id")
        tt, tid = r.get("target_type"), r.get("target_id")
        frm = id_by_ghost.get((norm.get(st, st), sid))
        to = id_by_ghost.get((norm.get(tt, tt), tid))
        if frm is None or to is None:
            warn(f"relationship {r.get('id')}: endpoint {st}/{sid}->{tt}/{tid} not in bundle; skipped")
            continue

        rtype = str(r.get("relationship_type") or "").strip().lower()
        pred, review = reg.ghost_map(rtype)
        note = (r.get("note") or "").strip()

        if reg.direction_fix(rtype, st):
            frm, to = to, frm
        pred, review, rev = reg.apply_note_rules(rtype, note, pred, review)
        if rev:
            frm, to = to, frm
        pred, frm, to = reg.canonical(pred, frm, to)

        key = reg.edge_key(pred, frm, to)
        if key in seen:
            prev = seen[key]
            if note and note not in (prev.get("role"), prev.get("notes")):
                prev.setdefault("notes", "")
                prev["notes"] = (prev["notes"] + f" / GHOST also says: {note}").strip()
                prev["tags"].append(f"ghost:mirror_rel_id={r['id']}")
            continue

        role = note if note and len(note) <= 40 else None
        notes = note if note and len(note) > 40 else None

        # employee metadata from the business record when the link is employment
        if pred == "employed_by":
            if st == "business":
                meta = employee_meta.get((sid, tid))
            else:
                meta = employee_meta.get((tt, frm if isinstance(frm, int) else tid))
            if meta:
                role = "; ".join(x for x in (role, meta) if x)

        rel = {
            "id": f"rel:ghost-{project_id}-{r['id']}",
            "from": frm, "to": to, "predicate": pred,
            "verification": "unverified",
            "evidence": [],
        }
        if role:
            rel["role"] = role
        if notes:
            rel["notes"] = notes
        if r.get("case_id"):
            rel["context"] = f"ghost:case_id={r['case_id']}"
        tags = [f"ghost:rel_id={r['id']}", f"ghost:type={rtype}"]
        for m in mirror_of.get(r["id"], []):
            tags.append(f"ghost:mirror_rel_id={m['id']}")
        if review:
            tags.append(reg.fallback.get("review_tag", "review:predicate"))
        rel["tags"] = tags
        seen[key] = rel
        relations.append(rel)

    return {
        "schema_version": "1.0",
        "title": next((p["name"] for p in data.get("projects", [])
                       if p.get("id") == project_id), f"GHOST project {project_id}"),
        "exported_at": export.get("exportDate") or now_iso(),
        "notes": f"Converted from GHOST export v{export.get('version')}, project {project_id}; "
                 f"registry {reg.raw.get('registry_version', '?')}.",
        "entities": entities,
        "relations": relations,
    }


# ---------------------------------------------------------------------------
# bundle -> GHOST
# ---------------------------------------------------------------------------

def empty_ghost_export(version=None):
    data = {k: [] for k in (
        "projects", "people", "businesses", "cryptoWallets", "relationships",
        "properties", "assets", "transactions", "wirelessNetworks", "osintRecords",
        "tools", "todos", "customFields", "modelOptions", "cases", "travelHistory")}
    return {"version": version or "1.5", "exportDate": now_iso(), "scope": "project", "data": data}


def ghost_from_bundle(bundle, reg, template=None, project_id=None):
    export = json.loads(json.dumps(template)) if template else \
        empty_ghost_export(reg.ghost.get("export_version"))
    data = export["data"]
    for k in ("people", "businesses", "relationships", "cryptoWallets", "projects"):
        data.setdefault(k, [])

    if project_id is None:
        projs = data.get("projects") or []
        if projs:
            project_id = projs[0]["id"]
        else:
            project_id = 2
            data["projects"].append({
                "id": project_id, "name": bundle.get("title", "import"),
                "description": None, "status": "active", "allow_cross_linking": False,
                "icon": None, "created_at": now_iso()})

    next_person = max((p.get("id", 0) for p in data["people"]), default=0) + 1
    next_business = max((b.get("id", 0) for b in data["businesses"]), default=0) + 1
    next_rel = max((r.get("id", 0) for r in data["relationships"]), default=0) + 1

    id_map = {}
    for ent in bundle.get("entities", []):
        et = ent.get("type")
        gh = ent.get("custom") or {}

        if et == "person":
            names = (ent.get("name") or "").split()
            first = ent.get("first_name") or (names[0] if names else ent.get("name"))
            last = ent.get("last_name") or (" ".join(names[1:]) if len(names) > 1 else None)
            osint = []
            for i in ent.get("identifiers", []):
                gtype = reg.ident_out.get(i.get("kind"))
                if not gtype:
                    warn(f"{ent['id']}: identifier kind {i.get('kind')!r} not in registry identifier_out; skipped")
                    continue
                osint.append({"type": gtype, "value": i.get("value"),
                              "notes": "; ".join(x for x in [i.get("platform"), i.get("notes")] if x)})
            locs = []
            for a in ent.get("addresses", []):
                kind = a.get("kind", "other")
                locs.append({
                    "type": kind if kind in reg.location_types else "other",
                    "label": a.get("label", ""), "address": a.get("line", ""),
                    "city": a.get("city", ""), "state": a.get("region", ""),
                    "postal_code": a.get("postal_code", ""), "country": a.get("country", ""),
                    "latitude": a.get("latitude"), "longitude": a.get("longitude"),
                    "notes": a.get("notes", "")})
            rec = {
                "id": next_person, "first_name": first, "last_name": last,
                "patronymic": ent.get("patronymic"),
                "aliases": ent.get("aliases", []),
                "date_of_birth": ent.get("birth_date"),
                "category": gh.get("ghost_category"), "status": gh.get("ghost_status"),
                "crm_status": gh.get("ghost_crm_status"), "case_name": gh.get("ghost_case_name"),
                "profile_picture_url": gh.get("ghost_profile_picture_url"),
                "notes": ent.get("notes"), "osint_data": osint,
                "attachments": [], "connections": [], "locations": locs,
                "custom_fields": {**gh, "bundle_id": ent["id"]},
                "created_at": now_iso(), "updated_at": now_iso(),
                "project_id": project_id, "case_id": gh.get("ghost_case_id"),
            }
            data["people"].append(rec)
            id_map[ent["id"]] = ("person", next_person)
            next_person += 1

        elif et == "org":
            rec = {
                "id": next_business, "name": ent.get("name"),
                "type": gh.get("ghost_type"), "industry": gh.get("ghost_industry"),
                "address": None, "city": None, "state": None, "country": None,
                "postal_code": None, "latitude": None, "longitude": None,
                "phone": None, "email": None, "website": None,
                "owner_person_id": None, "registration_number": None,
                "registration_date": gh.get("ghost_registration_date"),
                "status": gh.get("ghost_status", "active"), "employees": [],
                "notes": ent.get("notes"),
                "created_at": now_iso(), "updated_at": now_iso(),
                "owner_business_id": None, "project_id": project_id,
                "case_id": gh.get("ghost_case_id"),
                "custom_fields": {**gh, "bundle_id": ent["id"]},
            }
            for a in ent.get("addresses", []) or []:
                rec.update({"address": a.get("line"), "city": a.get("city"),
                            "state": a.get("region"), "country": a.get("country"),
                            "postal_code": a.get("postal_code"),
                            "latitude": a.get("latitude"), "longitude": a.get("longitude")})
                break
            for i in ent.get("identifiers", []):
                k, v = i.get("kind"), i.get("value")
                if k == "registration_number" and not rec["registration_number"]:
                    rec["registration_number"] = v
                elif k == "email" and not rec["email"]:
                    rec["email"] = v
                elif k == "phone" and not rec["phone"]:
                    rec["phone"] = v
                elif k == "url" and not rec["website"]:
                    rec["website"] = v
            data["businesses"].append(rec)
            id_map[ent["id"]] = ("business", next_business)
            next_business += 1

        else:
            warn(f"{ent['id']}: entity type {et!r} is not in registry entity_tables; skipped")

    for rel in bundle.get("relations", []):
        frm = id_map.get(rel.get("from"))
        to = id_map.get(rel.get("to"))
        if not frm or not to:
            warn(f"{rel.get('id')}: endpoint missing from export; skipped")
            continue

        pred = rel.get("predicate")
        if pred not in reg.predicates:
            warn(f"{rel.get('id')}: predicate {pred!r} is not in the registry")
        hit = reg.pred_to_ghost.get(pred)
        if hit is None:
            gtype = reg.fallback.get("unknown_connection_type", {}).get("predicate", "other")
            # the fallback predicate is itself a bundle predicate; find its ghost type
            for g, spec in reg.connection_types.items():
                if spec["predicate"] == gtype:
                    gtype = g
                    break
            warn(f"{rel.get('id')}: predicate {pred!r} has no GHOST connection_type in the registry; "
                 f"exported as {gtype!r} with the predicate in the note")
        else:
            gtype, swap = hit
            if swap:
                frm, to = to, frm

        if reg.direction_fix(gtype, frm[0]):
            frm, to = to, frm

        bits = []
        if rel.get("role"):
            bits.append(rel["role"])
        if rel.get("confidence") is not None:
            bits.append(f"confidence {rel['confidence']}")
        if rel.get("verification") and rel.get("verification") != "unverified":
            bits.append(rel["verification"])
        note = "; ".join(bits) or None
        if gtype == "other" and pred != "related_to":
            note = f"{pred}: {note}" if note else pred

        m = re.match(r"ghost:case_id=(\d+)$", rel.get("context") or "")
        case_id = int(m.group(1)) if m else None

        def add_row(src, dst):
            nonlocal next_rel
            data["relationships"].append({
                "id": next_rel, "project_id": project_id, "case_id": case_id,
                "source_type": src[0], "source_id": src[1],
                "target_type": dst[0], "target_id": dst[1],
                "relationship_type": gtype, "note": note,
                "created_at": now_iso(), "updated_at": now_iso()})
            next_rel += 1

        add_row(frm, to)
        if pred in reg.symmetric and reg.ghost.get("mirroring", {}).get("emit_reverse_row_for_symmetric"):
            add_row(to, frm)

    return export


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def find_registry(explicit):
    if explicit:
        return explicit
    env = os.environ.get("GHOST_REGISTRY")
    if env:
        return env
    here = os.path.dirname(os.path.abspath(__file__))
    for d in (os.getcwd(), here, os.path.join(here, "schema")):
        for name in REGISTRY_FILENAMES:
            p = os.path.join(d, name)
            if os.path.isfile(p):
                return p
    raise SystemExit("no registry found: pass --registry PATH or set GHOST_REGISTRY")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("to-bundle")
    b.add_argument("export")
    b.add_argument("--registry")
    b.add_argument("--project", type=int)
    g = sub.add_parser("to-ghost")
    g.add_argument("bundle")
    g.add_argument("--registry")
    g.add_argument("--template")
    g.add_argument("--project", type=int)
    args = ap.parse_args()

    reg = Registry(find_registry(args.registry))

    if args.cmd == "to-bundle":
        with open(args.export) as f:
            export = json.load(f)
        out = bundle_from_ghost(export, reg, args.project)
    else:
        with open(args.bundle) as f:
            bundle = json.load(f)
        template = None
        if args.template:
            with open(args.template) as f:
                template = json.load(f)
        out = ghost_from_bundle(bundle, reg, template, args.project)
    json.dump(out, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
