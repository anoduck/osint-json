#!/usr/bin/env python3
"""
ghost.py — GHOST OSINT CRM toolkit for osint-json.

Replaces ghost-adapter.py and ghost-merge.py. One script, two halves:
file operations and API operations.

File subcommands (work offline):
  to-bundle  GHOST export -> investigation bundle (registry-driven)
  to-ghost   bundle -> GHOST import file (new records only)
  ingest     GHOST-format file (AI chat output, another export) -> GHOST import file
  clean      GHOST export + recovery list -> complete rebuilt import file
  check      report duplicates, dangling references, unused cases, mirror notes

API subcommands (need a personal API token, Settings -> Security -> API tokens;
sent as "Authorization: Bearer ghost_..." read from --token or $GHOST_TOKEN;
server from --url or $GHOST_URL, default http://localhost:3001):
  fetch       GET  /api/export?project_id=N            -> writes an export file   (admin)
  new-project POST /api/projects {name}               -> prints the new project id (admin)
  push FILE   POST /api/import?project_id=N           -> imports a clean file     (admin)
  prune       DELETE records / re-point a recovery list against the live project
  drop-project DELETE /api/projects/{id}?confirm_name=NAME                        (admin)

GHOST's import always APPENDS: it assigns new ids and never updates or deletes.
A template export is used solely as an envelope (project block, modelOptions,
cases) -- never as data to carry along. GHOST values (connection types, option
lists, link-field mappings) come from the predicate registry
(schema/predicate-registry.json).

Bundles: schema_version 1.2 is emitted. to-ghost also accepts 1.0 and 1.1 and
upgrades them in memory to 1.2 (mapping death_date -> date_of_death).

GHOST requires a person's date of birth to be a full calendar date (YYYY-MM-DD);
a partial value such as "1979" or "2016-03" gets the person skipped at import.
This script is deliberately stricter than the bundle schema (which allows
partial dates): every path that writes a person into a GHOST import file or an
API create body normalises date_of_birth — valid full dates pass through, a
partial/invalid value is dropped to null with a warning and the original text
kept in custom_fields.birth_date_partial. `check` reports non-full birth dates.

GHOST relationship direction (v3.6.0 documented import format):
  a connection reads "the target is <type> to the source". parent from A to B
  means B is A's parent; employee from a business to a person means the person
  works for the business; owner from a business to a person means the person
  owns the business (business -> business owner links run owner -> owned).
  The registry's connection_types name the inverse predicate where GHOST's word
  is the inverse (parent -> child_of), so reading swaps the ends where needed.

GHOST link evidence (format 1.6, v3.6.0+): a relationship may carry confidence
(0-100), verification (unverified|confirmed|disputed|refuted), valid_from /
valid_to (partial dates allowed), and evidence ({source, url, date, note,
contradicts}). The bundle's 'corroborated' maps to GHOST's 'confirmed'.

Folders (repo root):
  data/      raw data (AI chat output, other tools)
  exports/   GHOST export files
  imports/   files generated for import into GHOST
  backups/   older exports / safety copies

Usage:
  ghost.py to-bundle exports/project-2.json --registry schema/predicate-registry.json
  ghost.py to-ghost  bundle.json --registry schema/predicate-registry.json \\
                     --template exports/project-2.json -o imports/from-bundle.json
  ghost.py ingest    data/chat-output.json --template exports/project-2.json \\
                     -o imports/from-chat.json
  ghost.py clean     exports/project-2.json --recovery ghost-recovery.json \\
                     -o imports/rebuilt.json
  ghost.py check     exports/project-2.json [--prev exports/older.json]
  ghost.py check     --api --project 2                 # check the live project
  ghost.py fetch     --project 2 -o exports/project-2.json
  ghost.py new-project --name "Sarasota v2"
  ghost.py push      imports/rebuilt.json --project 3 [--strict]
  ghost.py prune     --recovery ghost-recovery.json --project 2 [--execute]
  ghost.py prune     --ids person:28,business:7,relationship:60 --project 2 [--execute]
  ghost.py drop-project 2 --confirm "$PROJECT_NAME"

Registry resolution: --registry, $GHOST_REGISTRY, ./predicate-registry.json,
./registry.json, <script-dir>, <script-dir>/schema/.
Recovery resolution: --recovery, $GHOST_RECOVERY, ./ghost-recovery.json,
<script-dir>/ghost-recovery.json.
"""

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

REGISTRY_FILENAMES = ("predicate-registry.json", "registry.json")
RECOVERY_FILENAME = "ghost-recovery.json"

COLLECTIONS = (
    "people", "businesses", "cryptoWallets", "relationships",
    "properties", "assets", "transactions", "wirelessNetworks",
    "osintRecords", "tools", "todos", "customFields", "cases",
    "travelHistory",
)

TYPE_ENDPOINT = {
    "person": "people",
    "business": "businesses",
    "relationship": "relationships",
    "case": "cases",
    "crypto_wallet": "crypto-wallets",
}

GHOST_DATE_FIELDS = (
         ("people", ("date_of_birth", "date_of_death")),
         ("businesses", ("registration_date",)),
         ("relationships", ("valid_from", "valid_to")),
         )
BUNDLE_VERSION = "1.2"
BUNDLE_ACCEPTED = ("1.0", "1.1", "1.2")


def warn(msg):
    print(f"warning: {msg}", file=sys.stderr)


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

# ---------------------------------------------------------------------------
# More date sanitation functions for Ghost.
# ---------------------------------------------------------------------------


def _hold_partial(rec, field, v, table):
    """Keep the original text of a partial date somewhere harmless."""
    if table == "relationships":
        tag = f"(recorded as {v!r})"
        note = rec.get("note") or ""
        if tag not in note:
            rec["note"] = (note + " " + tag).strip()
    else:
        cf = rec.get("custom_fields")
        if not isinstance(cf, dict):
            cf = {}
            rec["custom_fields"] = cf
        cf[f"{field}_partial"] = v


def sanitize_ghost_dates(data):
    """GHOST stores dates in DATE columns: a partial value ('1992', '2023-03')
    fails the import with 'invalid input syntax for type date'. Set every date
    field to a full YYYY-MM-DD or null; keep the original via _hold_partial."""
    for table, fields in GHOST_DATE_FIELDS:
        for rec in data.get(table, []) or []:
            for field in fields:
                v = rec.get(field)
                if v in (None, ""):
                    continue
                full = valid_full_date(str(v))
                if full:
                    rec[field] = full
                    continue
                rec[field] = None
                _hold_partial(rec, field, v, table)
                warn(f"{table[:-1]} {rec.get('id')}: {field} {v!r} is not a full date; "
                     f"set null")
            for ev in rec.get("evidence") or []:
                if not isinstance(ev, dict):
                    continue
                d = ev.get("date")
                if d in (None, ""):
                    continue
                full = valid_full_date(str(d))
                if full:
                    ev["date"] = full
                    continue
                ev["date"] = None
                note = ev.get("note") or ""
                tag = f"(dated {d!r})"
                if tag not in note:
                    ev["note"] = (note + " " + tag).strip()
                warn(f"{table[:-1]} {rec.get('id')}: evidence date {d!r} is not a full date; "
                     f"set null")
    return data

# ---------------------------------------------------------------------------
# dates of birth: GHOST requires a full YYYY-MM-DD
# ---------------------------------------------------------------------------


def valid_full_date(value):
    """Return YYYY-MM-DD if value is a complete, real calendar date, else None.

    An ISO datetime is accepted and its date part returned. Bare years ('1979')
    and year-months ('2016-03') are NOT full dates for GHOST's date_of_birth.
    """
    if not isinstance(value, str):
        return None
    s = value.strip()
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})(?:[T ].*)?$", s)
    if not m:
        return None
    try:
        d = datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None
    return d.strftime("%Y-%m-%d")


def sanitize_dob(rec, where=""):
    """GHOST silently skips a person whose date_of_birth is not a full date.

    Set a valid full date (normalised), otherwise set it to null and keep the
    original text in custom_fields.birth_date_partial with a warning.
    """
    dob = rec.get("date_of_birth")
    if dob in (None, ""):
        return rec
    full = valid_full_date(str(dob))
    if full:
        rec["date_of_birth"] = full
        return rec
    rec["date_of_birth"] = None
    cf = rec.get("custom_fields")
    if not isinstance(cf, dict):
        cf = {}
        rec["custom_fields"] = cf
    cf["birth_date_partial"] = dob
    warn(f"{where} person {rec.get('id')}: date_of_birth {dob!r} is not a full date; "
         f"set to null, original kept in custom_fields.birth_date_partial "
         f"(GHOST skips a person whose birth date is not a full date)")
    return rec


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

        self.inverse_to_forward = {}
        for name, p in self.predicates.items():
            if not p.get("symmetric") and p.get("inverse") and p["inverse"] != name:
                self.inverse_to_forward[p["inverse"]] = name

        self.symmetric = {n for n, p in self.predicates.items() if p.get("symmetric")}

        self.connection_types = {
            k.lower(): v for k, v in self.ghost.get("connection_types", {}).items()}

        # predicate -> (ghost connection type, swap). Entries flagged
        # "export": true come first so they win when several connection types
        # map to the same predicate. Each entry contributes both its own
        # predicate and — when the GHOST name is the inverse of a bundle
        # predicate (parent -> child_of, employee -> employs) — the inverse's
        # forward predicate with swap=True, i.e. canonicalising exchanges the
        # ends.
        def add(pred, gtype, swap, overwrite=False):
            if pred in self.pred_to_ghost and not overwrite:
                return
            self.pred_to_ghost[pred] = (gtype, swap)

        self.pred_to_ghost = {}
        ordered = sorted(self.connection_types.items(),
                         key=lambda kv: (0 if kv[1].get("export") else 1))
        for gtype, spec in ordered:
            pred = spec["predicate"]
            if pred in self.predicates:
                add(pred, gtype, False)
            fwd = self.inverse_to_forward.get(pred)
            if fwd:
                add(fwd, gtype, True)

        self.direction_fixes = self.ghost.get("direction_fixes", [])
        self.note_rules = self.ghost.get("note_rules", [])
        self.ident_in = {k.lower(): v for k, v in self.ghost.get("identifier_in", {}).items()}
        self.ident_out = self.ghost.get("identifier_out", {})
        self.location_types = set(self.ghost.get("location_types", []))
        self.entity_tables = self.ghost.get("entity_tables", {})
        self.fallback = self.ghost.get("fallback", {})
        self.link_fields = self.ghost.get("link_fields", {}) or {}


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

    def direction_fix(self, gtype, source_type, target_type=None):
        """Reading-side fix: True when a GHOST row of this type, from this
        source type (and target type, when a fix names one), should be reversed
        to reach the bundle's direction."""
        for fx in self.direction_fixes:
            if fx.get("ghost_type", "").lower() != gtype:
                continue
            if fx.get("when_source_type", "").lower() != str(source_type).lower():
                continue
            wt = fx.get("when_target_type")
            if wt and str(wt).lower() != str(target_type).lower():
                continue
            return bool(fx.get("reverse"))
        return False

    def export_direction(self, gtype, frm_type, to_type):
        """True when a bundle row of this GHOST type, from frm_type to to_type,
        must be swapped so the GHOST row is written in GHOST's direction.

        Decided only by a direction_fix's `on_export` pair (e.g. employee and
        board_member are written business -> person; owner is written
        business -> person when a person owns the business). `when_source_type`
        and `when_target_type` are reading-side conditions and are not consulted
        here."""
        for fx in self.direction_fixes:
            if fx.get("ghost_type", "").lower() != gtype:
                continue
            oe = fx.get("on_export")
            if not oe:
                continue
            src = str(oe.get("source_type", "")).lower()
            dst = str(oe.get("target_type", "")).lower()
            if src == str(frm_type).lower() and dst == str(to_type).lower():
                return False
            if src == str(to_type).lower() and dst == str(frm_type).lower():
                return True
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

    def verification_to_bundle(self, value):
        table = self.link_fields.get("verification_to_bundle") or {}
        low = str(value or "").strip().lower()
        return table.get(low, "unverified")

    def verification_to_ghost(self, value):
        table = self.link_fields.get("verification_to_bundle") or {}
        rev = {v.lower(): k for k, v in table.items()}
        low = str(value or "").strip().lower()
        return rev.get(low, "unverified")

    def check_drift(self, export):
        opts = export.get("data", {}).get("modelOptions", []) or []
        if not opts:
            return
        # Deactivated options stay in the list with is_active: false; absent
        # means deleted. The list is complete.
        live = {str(o.get("option_value", "")).lower() for o in opts
                if o.get("model_type") == "connection_type"
                and o.get("is_active") is not False and o.get("option_value")}
        known = set(self.connection_types)
        implicit = {g for g, s in self.connection_types.items() if s.get("implicit")}
        for v in sorted(live - known):
            warn(f"GHOST connection_type {v!r} is live but not in the registry; "
                 f"rows using it will import as the fallback predicate")
        for v in sorted((known - live) - implicit):
            warn(f"registry lists GHOST connection_type {v!r}, which is not among "
                 f"this export's live option values")
        live_loc = {str(o.get("option_value", "")).lower() for o in opts
                    if o.get("model_type") == "location_type"
                    and o.get("is_active") is not False and o.get("option_value")}
        if live_loc:
            for v in sorted(live_loc - self.location_types):
                warn(f"GHOST location_type {v!r} is live but not in the registry")
            for v in sorted(self.location_types - live_loc):
                warn(f"registry lists GHOST location_type {v!r}, which is not among "
                     f"this export's live option values")


# ---------------------------------------------------------------------------
# GHOST -> bundle
# ---------------------------------------------------------------------------

def _ghost_evidence_to_bundle(items, reg):
    """GHOST evidence entries {source, url, date, note, contradicts} -> bundle
    evidence objects {kind, source, url, excerpt, supports}."""
    out = []
    default_kind = reg.link_fields.get("evidence_kind_default", "other")
    for ev in items or []:
        if not isinstance(ev, dict):
            continue
        item = {"kind": default_kind, "source": ev.get("source") or "unknown"}
        if ev.get("url"):
            item["url"] = ev["url"]
        note = ev.get("note") or ""
        if ev.get("date"):
            item["excerpt"] = f"[{ev['date']}] {note}".strip() if note else f"[{ev['date']}]"
        elif note:
            item["excerpt"] = note
        if ev.get("contradicts"):
            item["supports"] = "no"
        out.append(item)
    return out


def _bundle_evidence_to_ghost(items):
    """Bundle evidence objects -> GHOST format 1.6 evidence entries."""
    out = []
    for it in items or []:
        if not isinstance(it, dict):
            continue
        src = it.get("source") or it.get("kind") or "unknown"
        e = {"source": str(src)[:500]}
        if it.get("url"):
            e["url"] = it["url"]
        ca = it.get("collected_at")
        if ca:
            e["date"] = str(ca)[:10]
        if it.get("excerpt"):
            e["note"] = str(it["excerpt"])[:5000]
        if it.get("supports") == "no":
            e["contradicts"] = True
        out.append(e)
    return out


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
    if p.get("deceased"):
        ent["deceased"] = True
    dd = p.get("date_of_death") or p.get("dateOfDeath")
    if dd:
        ent["date_of_death"] = dd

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
    if b.get("trade_names"):
        ent["trade_names"] = list(b["trade_names"])
    if b.get("no_owner"):
        ent["no_owner"] = True

    custom = {"ghost_business_id": f"{b.get('project_id')}:{b['id']}"}
    for k in ("type", "industry", "status", "owner_person_id", "owner_business_id",
              "registration_date", "created_at", "updated_at", "case_id"):
        if b.get(k) not in (None, ""):
            custom[f"ghost_{k}"] = b[k]
    ent["custom"] = custom
    return ent


def bundle_from_ghost(export, reg, project_id=None):
    """Convert one GHOST export (project-scoped) into an investigation bundle.

    Returns a bundle dict (schema_version 1.2): ``entities`` built from the
    export's people and businesses, ``relations`` from its relationships.

    Entities
      * people  -> type "person", id "person:<project_id>-<ghost id>"
      * businesses -> type "org",  id "org:<project_id>-<ghost id>"
        (GHOST calls the table "business"; the bundle schema's entity type is
        "org". Every lookup that touches an entity type must go through the
        same business->org mapping — see etype_of in this function — or the
        relationship loop silently drops every business endpoint.)
      * GHOST-only bookkeeping (created_at, updated_at, category, status,
        ghost_case_id/name, ...) is kept under ``custom`` (ghost_* keys).
      * date_of_death comes from the export's date_of_death *or* dateOfDeath;
        ``deceased`` is copied only when true. Identifiers become
        ``identifiers[]`` via the registry's identifier_out map; locations go
        through the registry's location_types (unknown types become "other");
        addresses, aliases, notes, trade_names, no_owner are carried over.

    Relations
      * only rows whose relationship_type maps to a registry predicate are
        emitted (reg.ghost_map); an unmapped type becomes the registry
        fallback and carries the review_tag for checking.
      * GHOST's stored direction is reading-side data: reg.direction_fix
        reverses a row when its type is stored backwards (e.g. owner), the
        registry's note_rules may rename the predicate and/or reverse it, and
        reg.canonical then puts the pair in the bundle's direction.
      * rows are deduplicated by reg.edge_key(predicate, from, to); a second
        row for the same edge is recorded in ``tags`` as ghost:mirror_rel_id=
        and, if its note adds information, appended to the first row's notes.
        Rows whose endpoint is not an emitted entity are skipped with a
        warning (never emitted dangling).
      * link fields (GHOST 3.6 / format 1.6) are mapped: verification via
        reg.verification_to_bundle, evidence via _ghost_evidence_to_bundle,
        plus confidence, valid_from, valid_to; case_id becomes
        context "ghost:case_id=<id>"; tags carry ghost:rel_id and
        ghost:type=<relationship_type>.
      * employed_by rows pick up the role from the business's employees[]
        entries (employee_meta) when one matches.

    Parameters
      export     an export file as parsed JSON: {"version", "exportDate",
                 "scope", "data": {"people": [...], "businesses": [...],
                 "relationships": [...], "projects": [...], ...}}
      reg        a Registry (schema/predicate-registry.json)
      project_id the project to convert; rows with another project_id are
                 skipped, so an all-scope export yields one bundle per project

    The bundle is built in memory only — nothing is written here; the CLI
    (``to-bundle -o``) is responsible for saving it.
    """
    def etype_of(t):                       # GHOST type word -> key token
        """GHOST uses 'business'; the bundle schema calls the entity type 'org' — resolve here, never inline"""
        return {"business": "org"}.get(str(t or "").lower(), str(t or "").lower())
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
                id_by_ghost[(etype_of("business"), b["id"])] = ent["id"]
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

    rows, mirror_of, pair_seen = [], {}, {}
    for r in data.get("relationships", []):
        if r.get("project_id") != project_id:
            continue
        st, sid = r.get("source_type"), r.get("source_id")
        tt, tid = r.get("target_type"), r.get("target_id")
        pair = tuple(sorted(((etype_of(st), sid), (etype_of(tt), tid))))
        rtype = str(r.get("relationship_type") or "").strip().lower()
        mk = (rtype, pair)
        if mk in pair_seen:
            mirror_of.setdefault(pair_seen[mk]["id"], []).append(r)
            continue
        pair_seen[mk] = r
        rows.append(r)

    relations, seen = [], {}
    print("id_by_ghost key types:", sorted({t for t, _ in id_by_ghost}),
          "| norm:", norm, file=sys.stderr)
    for r in rows:
        st, sid = r.get("source_type"), r.get("source_id")
        tt, tid = r.get("target_type"), r.get("target_id")
        frm = id_by_ghost.get((etype_of(st), sid))
        to = id_by_ghost.get((etype_of(st), sid))
        if frm is None or to is None:
            warn(f"relationship {r.get('id')}: endpoint {etype_of(st)}/{sid} -> "
                 f"{etype_of(tt)}/{tid} not in bundle (keys like "
                 f"{sorted(id_by_ghost)[:1]}); skipped")
            continue

        rtype = str(r.get("relationship_type") or "").strip().lower()
        pred, review = reg.ghost_map(rtype)
        note = (r.get("note") or "").strip()

        if reg.direction_fix(rtype, st, tt):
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

        if pred == "employed_by":
            if st == "business":
                meta = employee_meta.get((sid, tid))
            else:
                meta = employee_meta.get((tt, frm if isinstance(frm, int) else tid))
            if meta:
                role = "; ".join(x for x in (role, meta) if x)

        verification = "unverified"
        if r.get("verification"):
            verification = reg.verification_to_bundle(r.get("verification"))

        rel = {
            "id": f"rel:ghost-{project_id}-{r['id']}",
            "from": frm, "to": to, "predicate": pred,
            "verification": verification,
            "evidence": _ghost_evidence_to_bundle(r.get("evidence"), reg),
        }
        if r.get("confidence") is not None:
            rel["confidence"] = r["confidence"]
        if r.get("valid_from"):
            rel["valid_from"] = r["valid_from"]
        if r.get("valid_to"):
            rel["valid_to"] = r["valid_to"]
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
        "schema_version": BUNDLE_VERSION,
        "title": next((p["name"] for p in data.get("projects", [])
                       if p.get("id") == project_id), f"GHOST project {project_id}"),
        "exported_at": export.get("exportDate") or now_iso(),
        "notes": f"Converted from GHOST export v{export.get('version')}, project {project_id}; "
                 f"registry {reg.raw.get('registry_version', '?')}.",
        "entities": entities,
        "relations": relations,
    }


# ---------------------------------------------------------------------------
# bundle version upgrade (1.0 / 1.1 -> 1.2)
# ---------------------------------------------------------------------------

def upgrade_bundle(bundle):
    """Accept bundle schema 1.0, 1.1 or 1.2 and return a 1.2 copy.

    1.0/1.1 used 'death_date' on entities; 1.2 renames it to 'date_of_death'
    (GHOST's key). Any other schema_version is rejected.
    """
    if not isinstance(bundle, dict):
        raise SystemExit("bundle is not a JSON object")
    ver = str(bundle.get("schema_version") or "1.0")
    if ver not in BUNDLE_ACCEPTED:
        raise SystemExit(f"bundle schema_version {ver!r} is not supported "
                         f"(accepted: {', '.join(BUNDLE_ACCEPTED)})")
    doc = json.loads(json.dumps(bundle))
    mapped = 0
    if ver in ("1.0", "1.1"):
        for ent in doc.get("entities", []) or []:
            if not isinstance(ent, dict):
                continue
            if "death_date" in ent:
                dd = ent.pop("death_date")
                if "date_of_death" not in ent or ent.get("date_of_death") in (None, ""):
                    ent["date_of_death"] = dd
                mapped += 1
        doc["schema_version"] = BUNDLE_VERSION
        if mapped:
            print(f"upgrade: bundle schema {ver} -> {BUNDLE_VERSION}; "
                  f"mapped {mapped} death_date -> date_of_death", file=sys.stderr)
    return doc


# ---------------------------------------------------------------------------
# envelope + bundle -> GHOST
# ---------------------------------------------------------------------------

def empty_envelope(version="1.6"):
    data = {k: [] for k in (
        "projects", "people", "businesses", "cryptoWallets", "relationships",
        "properties", "assets", "transactions", "wirelessNetworks", "osintRecords",
        "tools", "todos", "customFields", "modelOptions", "cases", "travelHistory")}
    return {"version": version, "exportDate": now_iso(), "scope": "project", "data": data}


def ghost_from_bundle(bundle, reg, template=None, project_id=None):
    # The template is an ENVELOPE only. Its records are NOT copied into the
    # output: GHOST's importer appends, so echoing them back would duplicate
    # everything already in the project.
    bundle = upgrade_bundle(bundle)
    export = empty_envelope(reg.ghost.get("export_version") or "1.6")
    if template:
        t = template.get("data", {}) or {}
        export["version"] = template.get("version") or export["version"]
        export["scope"] = template.get("scope") or export["scope"]
        export["data"]["projects"] = json.loads(json.dumps(t.get("projects", [])))
        export["data"]["modelOptions"] = json.loads(json.dumps(t.get("modelOptions", [])))
        export["data"]["cases"] = json.loads(json.dumps(t.get("cases", [])))
    data = export["data"]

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
                "deceased": bool(ent.get("deceased", False)),
                "date_of_death": ent.get("date_of_death"),
                "category": gh.get("ghost_category"), "status": gh.get("ghost_status"),
                "crm_status": gh.get("ghost_crm_status"), "case_name": gh.get("ghost_case_name"),
                "profile_picture_url": gh.get("ghost_profile_picture_url"),
                "notes": ent.get("notes"), "osint_data": osint,
                "attachments": [], "connections": [], "locations": locs,
                "custom_fields": {**gh, "bundle_id": ent["id"]},
                "created_at": now_iso(), "updated_at": now_iso(),
                "project_id": project_id, "case_id": gh.get("ghost_case_id"),
            }
            sanitize_dob(rec, "to-ghost:")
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
                "trade_names": list(ent.get("trade_names") or []),
                "no_owner": bool(ent.get("no_owner", False)),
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

        if reg.export_direction(gtype, frm[0], to[0]):
            frm, to = to, frm

        bits = []
        if rel.get("role"):
            bits.append(rel["role"])
        note = "; ".join(bits) or None
        if gtype == "other" and pred != "related_to":
            note = f"{pred}: {note}" if note else pred

        m = re.match(r"ghost:case_id=(\d+)$", rel.get("context") or "")
        case_id = int(m.group(1)) if m else None

        verification = reg.verification_to_ghost(rel.get("verification")) \
            if rel.get("verification") else "unverified"
        evidence = _bundle_evidence_to_ghost(rel.get("evidence"))

        def add_row(src, dst):
            nonlocal next_rel
            row = {
                "id": next_rel, "project_id": project_id, "case_id": case_id,
                "source_type": src[0], "source_id": src[1],
                "target_type": dst[0], "target_id": dst[1],
                "relationship_type": gtype, "note": note,
                "confidence": rel.get("confidence"),
                "verification": verification,
                "valid_from": rel.get("valid_from"),
                "valid_to": rel.get("valid_to"),
                "evidence": json.loads(json.dumps(evidence)),
                "created_at": now_iso(), "updated_at": now_iso(),
            }
            data["relationships"].append(row)
            next_rel += 1

        add_row(frm, to)
        if pred in reg.symmetric and reg.ghost.get("mirroring", {}).get("emit_reverse_row_for_symmetric"):
            add_row(to, frm)

    sanitize_ghost_dates(data)
    return export


# ---------------------------------------------------------------------------
# ingest: GHOST-format file -> GHOST import file (new records only)
# ---------------------------------------------------------------------------

def ingest(src, template=None, project_id=None):
    sdata = src.get("data", {}) or {}
    tdata = (template or {}).get("data", {}) or {}

    export = empty_envelope(src.get("version") or (template or {}).get("version") or "1.6")
    data = export["data"]
    data["modelOptions"] = json.loads(json.dumps(
        tdata.get("modelOptions") or sdata.get("modelOptions") or []))

    if tdata.get("projects"):
        data["projects"] = json.loads(json.dumps(tdata["projects"]))
    if project_id is None:
        projs = data["projects"]
        project_id = projs[0]["id"] if projs else 2
    if not data["projects"]:
        srcp = (sdata.get("projects") or [{}])[0]
        data["projects"] = [{"id": project_id, "name": srcp.get("name") or "import",
                             "description": None, "status": "active",
                             "allow_cross_linking": False, "icon": None,
                             "created_at": now_iso()}]
    eps = data["projects"]
    if eps[0].get("id") != project_id and project_id is not None:
        eps[0]["id"] = project_id
    proj_id = eps[0]["id"]

    # cases: reuse a template case with the same name, else add a new one
    cases_out = json.loads(json.dumps(tdata.get("cases", []) or []))
    case_by_name = {c.get("case_name"): c.get("id") for c in cases_out}
    case_map = {}
    for c in sdata.get("cases", []) or []:
        name = c.get("case_name")
        if name in case_by_name:
            case_map[c.get("id")] = case_by_name[name]
            continue
        new = json.loads(json.dumps(c))
        new["id"] = max((x.get("id", 0) for x in cases_out), default=0) + 1
        new["project_id"] = proj_id
        cases_out.append(new)
        case_by_name[name] = new["id"]
        case_map[c.get("id")] = new["id"]
    data["cases"] = cases_out

    # people
    pmap = {}
    n = 0
    for p in sdata.get("people", []) or []:
        if not (p.get("first_name") or p.get("last_name") or p.get("name")):
            warn(f"person {p.get('id')}: no name; GHOST rejects nameless records — skipped")
            continue
        n += 1
        q = json.loads(json.dumps(p))
        q["id"] = n
        q["project_id"] = proj_id
        if q.get("case_id") is not None:
            q["case_id"] = case_map.get(q["case_id"], q["case_id"])
        q["connections"] = []
        q.setdefault("deceased", False)
        q.setdefault("date_of_death", None)
        sanitize_dob(q, "ingest:")
        data["people"].append(q)
        pmap[p.get("id")] = n

    # businesses
    bmap = {}
    m = 0
    for b in sdata.get("businesses", []) or []:
        m += 1
        q = json.loads(json.dumps(b))
        q["id"] = m
        q["project_id"] = proj_id
        if q.get("case_id") is not None:
            q["case_id"] = case_map.get(q["case_id"], q["case_id"])
        if q.get("owner_person_id") is not None:
            q["owner_person_id"] = pmap.get(q["owner_person_id"], q["owner_person_id"])
        if q.get("owner_business_id") is not None:
            q["owner_business_id"] = bmap.get(q["owner_business_id"], q["owner_business_id"])
        for emp in q.get("employees") or []:
            if emp.get("person_id") is not None:
                emp["person_id"] = pmap.get(emp["person_id"], emp["person_id"])
        q.setdefault("trade_names", [])
        q.setdefault("no_owner", False)
        data["businesses"].append(q)
        bmap[b.get("id")] = m

    # crypto wallets
    w = 0
    for wal in sdata.get("cryptoWallets", []) or []:
        w += 1
        q = json.loads(json.dumps(wal))
        q["id"] = w
        q["project_id"] = proj_id
        data["cryptoWallets"].append(q)

    # online accounts (format 1.7)
    if sdata.get("onlineAccounts") is not None:
        oas = []
        for oa in sdata.get("onlineAccounts") or []:
            q = json.loads(json.dumps(oa))
            q["project_id"] = proj_id
            if q.get("person_id") is not None:
                q["person_id"] = pmap.get(q["person_id"], q["person_id"])
            if q.get("business_id") is not None:
                q["business_id"] = bmap.get(q["business_id"], q["business_id"])
            oas.append(q)
        data["onlineAccounts"] = oas

    # relationships
    rmap = {"person": pmap, "business": bmap}
    r = 0
    for rel in sdata.get("relationships", []) or []:
        if rel.get("case_id") is not None:
            rel = dict(rel, case_id=case_map.get(rel["case_id"], rel["case_id"]))
        st, tt = rel.get("source_type"), rel.get("target_type")
        if st not in rmap or tt not in rmap:
            warn(f"relationship {rel.get('id')}: unknown endpoint type {st!r}/{tt!r}; skipped")
            continue
        if rel.get("source_id") not in rmap[st] or rel.get("target_id") not in rmap[tt]:
            warn(f"relationship {rel.get('id')}: endpoint missing (dropped with a nameless "
                 f"person?) — skipped")
            continue
        r += 1
        q = json.loads(json.dumps(rel))
        q["id"] = r
        q["project_id"] = proj_id
        q["source_id"] = rmap[st][rel["source_id"]]
        q["target_id"] = rmap[tt][rel["target_id"]]
        data["relationships"].append(q)

    sanitize_ghost_dates(data)
    _drop_dangling(data)
    return export


def _drop_dangling(data):
    pids = {p["id"] for p in data.get("people", [])}
    bids = {b["id"] for b in data.get("businesses", [])}
    ids = {"person": pids, "business": bids}
    out = []
    for r in data.get("relationships", []):
        st, tt = r.get("source_type"), r.get("target_type")
        if st in ids and r.get("source_id") not in ids[st]:
            warn(f"relationship {r.get('id')}: source {st}/{r.get('source_id')} missing; dropped")
            continue
        if tt in ids and r.get("target_id") not in ids[tt]:
            warn(f"relationship {r.get('id')}: target {tt}/{r.get('target_id')} missing; dropped")
            continue
        out.append(r)
    data["relationships"] = out


# ---------------------------------------------------------------------------
# clean: export + recovery list -> complete rebuilt import file
# ---------------------------------------------------------------------------

PERSON_DEFAULTS = {
    "first_name": None, "last_name": None, "patronymic": None, "aliases": [],
    "date_of_birth": None, "deceased": False, "date_of_death": None,
    "category": None, "status": None, "crm_status": None,
    "case_name": None, "profile_picture_url": None, "notes": None, "osint_data": [],
    "attachments": [], "connections": [], "locations": [], "custom_fields": {},
    "created_at": None, "updated_at": None, "project_id": None, "case_id": None,
}

BUSINESS_DEFAULTS = {
    "name": None, "type": None, "industry": None, "address": None, "city": None,
    "state": None, "country": None, "postal_code": None, "latitude": None,
    "longitude": None, "phone": None, "email": None, "website": None,
    "owner_person_id": None, "registration_number": None, "registration_date": None,
    "status": "active", "employees": [], "trade_names": [], "no_owner": False,
    "notes": None, "created_at": None,
    "updated_at": None, "owner_business_id": None, "project_id": None, "case_id": None,
}

TABLE = {"person": "people", "business": "businesses"}


def _dedupe_relationships(data):
    seen = {}
    out = []
    for r in data.get("relationships", []):
        key = (r.get("source_type"), r.get("source_id"),
               r.get("target_type"), r.get("target_id"),
               r.get("relationship_type"))
        if key in seen:
            warn(f"duplicate relationship after merge dropped: {key} "
                 f"(ids {seen[key]} and {r.get('id')})")
            continue
        seen[key] = r.get("id")
        out.append(r)
    data["relationships"] = out


def _apply_merge(data, act):
    rtype = act["type"]
    keep = act["keep"]
    drops = set(act.get("drop", []))
    table = TABLE[rtype]

    keep_rec = next((x for x in data[table] if x.get("id") == keep), None)
    if keep_rec is None:
        warn(f"merge: keep record {rtype}/{keep} not found; skipped")
        return

    # if merging businesses, carry employee entries over to the keeper
    if rtype == "business":
        have = {e.get("person_id") for e in keep_rec.get("employees") or []}
        for x in data[table]:
            if x.get("id") in drops:
                for emp in x.get("employees") or []:
                    if emp.get("person_id") not in have:
                        keep_rec.setdefault("employees", []).append(emp)
                        have.add(emp.get("person_id"))

    maps = {"person": {}, "business": {}}
    for d in drops:
        maps[rtype][d] = keep

    for r in data.get("relationships", []):
        st, tt = r.get("source_type"), r.get("target_type")
        if st in maps and r.get("source_id") in maps[st]:
            r["source_id"] = maps[st][r["source_id"]]
        if tt in maps and r.get("target_id") in maps[tt]:
            r["target_id"] = maps[tt][r["target_id"]]
    for b in data.get("businesses", []):
        if b.get("owner_person_id") in maps["person"]:
            b["owner_person_id"] = maps["person"][b["owner_person_id"]]
        if b.get("owner_business_id") in maps["business"]:
            b["owner_business_id"] = maps["business"][b["owner_business_id"]]
        for emp in b.get("employees") or []:
            if emp.get("person_id") in maps["person"]:
                emp["person_id"] = maps["person"][emp["person_id"]]
    for oa in data.get("onlineAccounts", []) or []:
        if oa.get("person_id") in maps["person"]:
            oa["person_id"] = maps["person"][oa["person_id"]]
        if oa.get("business_id") in maps["business"]:
            oa["business_id"] = maps["business"][oa["business_id"]]

    data[table] = [x for x in data[table] if x.get("id") not in drops]
    _dedupe_relationships(data)


def _apply_delete(data, act):
    table = TABLE[act["type"]]
    ids = set(act.get("ids") or [act.get("id")])
    data[table] = [x for x in data[table] if x.get("id") not in ids]
    for r in data.get("relationships", []):
        if r.get("source_id") in ids or r.get("target_id") in ids:
            warn(f"relationship {r.get('id')} still references deleted record "
                 f"{r.get('source_id')}->{r.get('target_id')}")
    _dedupe_relationships(data)


def _apply_set(data, act):
    table = TABLE[act["type"]]
    hit = next((x for x in data[table] if x.get("id") == act["id"]), None)
    if hit is None:
        warn(f"set: {act['type']}/{act['id']} not found; skipped")
        return
    hit.update(act.get("fields", {}))
    hit["updated_at"] = now_iso()


def _apply_add(data, act):
    rtype = act["type"]
    table = TABLE[rtype]
    rec = json.loads(json.dumps(act["record"]))
    rec["id"] = max((x.get("id", 0) for x in data[table]
                     if isinstance(x.get("id"), int)), default=0) + 1
    defaults = PERSON_DEFAULTS if rtype == "person" else BUSINESS_DEFAULTS
    for k, v in defaults.items():
        rec.setdefault(k, json.loads(json.dumps(v)))
    rec["created_at"] = rec.get("created_at") or now_iso()
    rec["updated_at"] = now_iso()
    data[table].append(rec)
    return (rtype, rec["id"])


def _endpoint(v, etype, refs):
    if isinstance(v, dict) and "ref" in v:
        return refs[v["ref"]]
    if isinstance(v, str):
        key = v[4:] if v.startswith("ref:") else v
        if key in refs:
            return refs[key]
    return (etype, v)


def _add_rel_row(data, src, dst, rtype, note, case_id, mirror=False, extra=None):
    extra = extra or {}

    def row(a, b):
        r = {"id": max((r.get("id", 0) for r in data["relationships"]
                        if isinstance(r.get("id"), int)), default=0) + 1,
             "project_id": None, "case_id": case_id,
             "source_type": a[0], "source_id": a[1],
             "target_type": b[0], "target_id": b[1],
             "relationship_type": rtype, "note": note,
             "created_at": now_iso(), "updated_at": now_iso()}
        for k, v in extra.items():
            if v not in (None, ""):
                r[k] = json.loads(json.dumps(v))
        return r
    data["relationships"].append(row(src, dst))
    if mirror:
        data["relationships"].append(row(dst, src))


def _apply_relate(data, act, refs):
    st = act.get("source_type", "person")
    tt = act.get("target_type", "person")
    src = _endpoint(act.get("source"), st, refs)
    dst = _endpoint(act.get("target"), tt, refs)
    extra = {k: act.get(k) for k in
             ("confidence", "verification", "valid_from", "valid_to", "evidence")}
    _add_rel_row(data, src, dst, act.get("relationship_type"), act.get("note"),
                 act.get("case_id"), bool(act.get("mirror")), extra)


def _renumber_and_place(data, project_id):
    """Renumber every id from 1 and rewrite all internal references."""
    cases = data.get("cases") or []
    old_cases = [c["id"] for c in cases]
    cmap = {o: i for i, o in enumerate(old_cases, 1)}
    for c in cases:
        c["id"] = cmap[c["id"]]
        c["project_id"] = project_id

    pmap = bmap = {}
    for rtype, table in TABLE.items():
        rows = data.get(table, [])
        old = [x["id"] for x in rows]
        m = {o: i for i, o in enumerate(old, 1)}
        for x in rows:
            x["id"] = m[x["id"]]
            x["project_id"] = project_id
            if x.get("case_id") is not None:
                x["case_id"] = cmap.get(x["case_id"], x["case_id"])
        if rtype == "person":
            pmap = m
        else:
            bmap = m

    rels = data.get("relationships", [])
    for i, r in enumerate(rels, 1):
        r["id"] = i
        r["project_id"] = project_id
        if r.get("source_type") in ("person", "business"):
            m = pmap if r["source_type"] == "person" else bmap
            r["source_id"] = m.get(r["source_id"], r["source_id"])
        if r.get("target_type") in ("person", "business"):
            m = pmap if r["target_type"] == "person" else bmap
            r["target_id"] = m.get(r["target_id"], r["target_id"])
        if r.get("case_id") is not None:
            r["case_id"] = cmap.get(r["case_id"], r["case_id"])

    for b in data.get("businesses", []):
        if b.get("owner_person_id") is not None:
            b["owner_person_id"] = pmap.get(b["owner_person_id"], b["owner_person_id"])
        if b.get("owner_business_id") is not None:
            b["owner_business_id"] = bmap.get(b["owner_business_id"], b["owner_business_id"])
        for emp in b.get("employees") or []:
            if emp.get("person_id") is not None:
                emp["person_id"] = pmap.get(emp["person_id"], emp["person_id"])

    for i, oa in enumerate(data.get("onlineAccounts", []) or [], 1):
        oa["id"] = i
        oa["project_id"] = project_id
        if oa.get("person_id") is not None:
            oa["person_id"] = pmap.get(oa["person_id"], oa["person_id"])
        if oa.get("business_id") is not None:
            oa["business_id"] = bmap.get(oa["business_id"], oa["business_id"])


def clean(export, recovery, project_id=None):
    data = json.loads(json.dumps(export.get("data", {})))
    for k in COLLECTIONS:
        data.setdefault(k, [])
    data.setdefault("cases", [])
    data.setdefault("modelOptions", [])

    refs = {}
    for act in recovery.get("actions", []):
        op = act.get("op")
        if op == "merge":
            _apply_merge(data, act)
        elif op == "delete":
            _apply_delete(data, act)
        elif op == "set":
            _apply_set(data, act)
        elif op == "add":
            key = act.get("ref") or f"{act['type']}:{act['record'].get('name') or act['record'].get('last_name')}"
            refs[key] = _apply_add(data, act)
        elif op == "relate":
            _apply_relate(data, act, refs)
        else:
            warn(f"recovery: unknown op {op!r}; skipped")

    for p in data.get("people", []):
        p.setdefault("deceased", False)
        p.setdefault("date_of_death", None)
        sanitize_dob(p, "clean:")
    for b in data.get("businesses", []):
        b.setdefault("trade_names", [])
        b.setdefault("no_owner", False)

    _dedupe_relationships(data)
    _drop_dangling(data)

    if project_id is None:
        project_id = recovery.get("project_id")
    src_proj = (export.get("data", {}).get("projects") or [{}])[0]
    if project_id is None:
        project_id = src_proj.get("id", 2)

    _renumber_and_place(data, project_id)

    out = empty_envelope(export.get("version") or "1.6")
    out["scope"] = export.get("scope") or "project"
    out["data"]["projects"] = [{
        "id": project_id,
        "name": recovery.get("project_name") or src_proj.get("name") or "rebuilt",
        "description": src_proj.get("description"),
        "status": src_proj.get("status") or "active",
        "allow_cross_linking": bool(src_proj.get("allow_cross_linking", False)),
        "icon": src_proj.get("icon"),
        "created_at": src_proj.get("created_at") or now_iso(),
    }]
    out["data"]["modelOptions"] = data.get("modelOptions", [])
    for k in COLLECTIONS:
        out["data"][k] = data.get(k, [])
    if "onlineAccounts" in data:
        out["data"]["onlineAccounts"] = data["onlineAccounts"]

    print(f"clean: {len(out['data']['people'])} people, "
          f"{len(out['data']['businesses'])} businesses, "
          f"{len(out['data']['relationships'])} relationships, "
          f"{len(out['data']['cases'])} cases", file=sys.stderr)
    sanitize_ghost_dates(out["data"])
    return out


# ---------------------------------------------------------------------------
# check: report what still needs attention
# ---------------------------------------------------------------------------

def _norm_name(p):
    return " ".join(x for x in (p.get("first_name"), p.get("last_name")) if x).strip().lower()


def check_export(export, prev=None):
    data = export.get("data", {})
    people = data.get("people", []) or []
    businesses = data.get("businesses", []) or []
    rels = data.get("relationships", []) or []
    cases = data.get("cases", []) or []

    print(f"export: {len(people)} people, {len(businesses)} businesses, "
          f"{len(rels)} relationships, {len(cases)} cases, "
          f"{len(data.get('modelOptions', []))} modelOptions")

    # --- duplicate people by name
    groups = {}
    for p in people:
        groups.setdefault(_norm_name(p), []).append(p)
    for name, ps in sorted(groups.items()):
        if name and len(ps) > 1:
            print(f"DUPLICATE PERSON {name!r}: ids {[x['id'] for x in ps]} "
                  f"(notes={[bool(x.get('notes')) for x in ps]}, "
                  f"osint={[len(x.get('osint_data') or []) for x in ps]})")
        if not name:
            print(f"NOTICE person ids {[x['id'] for x in ps]} have no name")

    # --- duplicate businesses by name
    bg = {}
    for b in businesses:
        bg.setdefault((b.get("name") or "").strip().lower(), []).append(b)
    for name, bs in sorted(bg.items()):
        if name and len(bs) > 1:
            print(f"DUPLICATE BUSINESS {name!r}: ids {[x['id'] for x in bs]} "
                  f"(details={[bool(x.get('notes') or x.get('employees')) for x in bs]})")

    # --- birth dates GHOST would reject, and deceased flags
    for p in people:
        dob = p.get("date_of_birth")
        if dob and not valid_full_date(str(dob)):
            print(f"NOTICE person {p['id']}: date_of_birth {dob!r} is not a full date "
                  f"(GHOST will skip this person on import)")
        notes = p.get("notes") or ""
        if re.search(r"\b(deceased|died|obituary)\b", notes, re.I) \
                and not p.get("deceased") and not p.get("date_of_death"):
            print(f"NOTICE person {p['id']} notes suggest deceased but deceased=false")
        if p.get("deceased") and not p.get("date_of_death"):
            print(f"NOTICE person {p['id']} deceased=true without date_of_death")

    # --- dangling references
    pids = {p["id"] for p in people}
    bids = {b["id"] for b in businesses}
    cids = {c.get("id") for c in cases}
    for r in rels:
        st, tt = r.get("source_type"), r.get("target_type")
        if st == "person" and r.get("source_id") not in pids:
            print(f"DANGLING relationship {r.get('id')}: source person {r.get('source_id')} missing")
        if st == "business" and r.get("source_id") not in bids:
            print(f"DANGLING relationship {r.get('id')}: source business {r.get('source_id')} missing")
        if tt == "person" and r.get("target_id") not in pids:
            print(f"DANGLING relationship {r.get('id')}: target person {r.get('target_id')} missing")
        if tt == "business" and r.get("target_id") not in bids:
            print(f"DANGLING relationship {r.get('id')}: target business {r.get('target_id')} missing")
        if r.get("case_id") is not None and r.get("case_id") not in cids:
            print(f"DANGLING relationship {r.get('id')}: case_id {r.get('case_id')} missing")
        if r.get("source_type") == r.get("target_type") and r.get("source_id") == r.get("target_id"):
            print(f"NOTICE relationship {r.get('id')}: self-link")
    for b in businesses:
        for emp in b.get("employees") or []:
            if emp.get("person_id") is not None and emp["person_id"] not in pids:
                print(f"DANGLING business {b['id']} employee person_id {emp['person_id']}")
        if b.get("owner_person_id") is not None and b["owner_person_id"] not in pids:
            print(f"DANGLING business {b['id']} owner_person_id {b['owner_person_id']}")

    # --- cases
    used = {}
    for p in people:
        if p.get("case_id") is not None:
            used[p["case_id"]] = used.get(p["case_id"], 0) + 1
    for b in businesses:
        if b.get("case_id") is not None:
            used[b["case_id"]] = used.get(b["case_id"], 0) + 1
    for r in rels:
        if r.get("case_id") is not None:
            used[r["case_id"]] = used.get(r["case_id"], 0) + 1
    for c in cases:
        n = used.get(c.get("id"), 0)
        if n == 0:
            print(f"UNUSED case {c.get('id')} {c.get('case_name')!r}: no record references it")
    for p in people:
        if p.get("case_name") and p.get("case_id") is None:
            print(f"NOTICE person {p['id']} has case_name {p.get('case_name')!r} but case_id is null")
        elif p.get("case_id") is not None and p.get("case_name"):
            cn = next((c.get("case_name") for c in cases if c.get("id") == p["case_id"]), None)
            if cn != p["case_name"]:
                print(f"NOTICE person {p['id']} case_name {p.get('case_name')!r} "
                      f"!= case {p['case_id']} name {cn!r}")

    # --- duplicated (symmetrical) relationships and identical-note mirror pairs
    keys = {}
    for r in rels:
        k = (r.get("source_type"), r.get("source_id"), r.get("target_type"),
             r.get("target_id"), r.get("relationship_type"))
        keys.setdefault(k, []).append(r.get("id"))
    for k, ids in keys.items():
        if len(ids) > 1:
            print(f"DUPLICATE RELATIONSHIP {k}: ids {ids}")

    byend = {}
    for r in rels:
        a = (r.get("source_type"), r.get("source_id"))
        b = (r.get("target_type"), r.get("target_id"))
        byend[(r.get("relationship_type"), a, b)] = r
    mirror_same_note = 0
    examples = []
    for (rt, a, b), r in byend.items():
        rev = byend.get((rt, b, a))
        if rev and r.get("note") and r.get("note") == rev.get("note"):
            mirror_same_note += 1
            if len(examples) < 8:
                examples.append((r.get("id"), rev.get("id"), r.get("relationship_type"), r.get("note")))
    print(f"mirror pairs sharing an identical note: {mirror_same_note} "
          f"(reverse rows likely read the wrong way; e.g. {examples[:5]})")

    # --- isolated people
    referenced = set()
    for r in rels:
        if r.get("source_type") == "person":
            referenced.add(r.get("source_id"))
        if r.get("target_type") == "person":
            referenced.add(r.get("target_id"))
    for b in businesses:
        for emp in b.get("employees") or []:
            if emp.get("person_id") is not None:
                referenced.add(emp["person_id"])
    orphans = [p for p in people if p["id"] not in referenced]
    if orphans:
        print("ISOLATED people (no relationship and no employee link): "
              + ", ".join(f"{p['id']} {_norm_name(p) or '(unnamed)'}" for p in orphans))

    # --- diff against an earlier export
    if prev:
        pdata = prev.get("data", {})
        print(f"diff against earlier export ({len(pdata.get('people', []) or [])} people):")
        for table in ("people", "businesses", "relationships", "cases"):
            old = {x.get("id") for x in (pdata.get(table) or [])}
            new = {x.get("id") for x in (data.get(table) or [])}
            gone = sorted(old - new)
            added = sorted(new - old)
            if gone:
                print(f"  {table} removed from current: {gone}")
            if added:
                print(f"  {table} added since earlier: {added}")
            if not gone and not added:
                print(f"  {table}: unchanged id set")


# ---------------------------------------------------------------------------
# API client (stdlib only)
# ---------------------------------------------------------------------------

def api_config(args):
    url = (getattr(args, "url", None) or os.environ.get("GHOST_URL")
           or "http://localhost:3001").rstrip("/")
    token = getattr(args, "token", None) or os.environ.get("GHOST_TOKEN")
    if not token:
        raise SystemExit("no API token: pass --token or set GHOST_TOKEN "
                         "(create one under Settings -> Security -> API tokens)")
    return url, token


def api_call(conf, method, path, body=None, query=None):
    """Send one request to /api<path>. Returns (status, parsed-or-text)."""
    base, token = conf
    url = base + "/api" + path
    if query:
        q = {k: v for k, v in query.items() if v is not None}
        if q:
            url += "?" + urllib.parse.urlencode(q)
    headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            raw = resp.read()
            status = resp.status
    except urllib.error.HTTPError as err:
        raw = err.read()
        status = err.code
    except urllib.error.URLError as err:
        raise SystemExit(f"cannot reach {base}: {err.reason}")
    if not raw:
        return status, None
    text = raw.decode("utf-8", "replace")
    try:
        return status, json.loads(text)
    except ValueError:
        return status, text


def _fail(what, status, body):
    detail = body
    if isinstance(body, dict):
        detail = body.get("error", body)
        if "fields" in body:
            detail = f"{detail} {json.dumps(body['fields'])}"
        for key in ("details", "errors"):
            if body.get(key):
                detail = f"{detail} - {key}: {json.dumps(body[key])}"
    raise SystemExit(f"{what}: HTTP {status}: {detail}")


def cmd_fetch(args):
    conf = api_config(args)
    status, body = api_call(conf, "GET", "/export", query={"project_id": args.project})
    if status != 200:
        _fail("export", status, body)
    emit(body, args.output)
    d = body.get("data", {}) if isinstance(body, dict) else {}
    print(f"fetched: {len(d.get('people', []))} people, {len(d.get('businesses', []))} "
          f"businesses, {len(d.get('relationships', []))} relationships", file=sys.stderr)


def cmd_new_project(args):
    conf = api_config(args)
    status, body = api_call(conf, "POST", "/projects",
                            body={"name": args.name, "status": "active"})
    if status not in (200, 201):
        _fail("create project", status, body)
    pid = body.get("id") if isinstance(body, dict) else None
    if pid is None and isinstance(body, dict):
        pid = (body.get("project") or {}).get("id")
    print(json.dumps(body, indent=2))
    if pid is not None:
        print(f"project id: {pid}", file=sys.stderr)


def cmd_drop_project(args):
    conf = api_config(args)
    if not args.execute:
        print(f"would DELETE /api/projects/{args.id}?confirm_name={args.confirm!r} "
              f"(dry run; add --execute)")
        return
    status, body = api_call(conf, "DELETE", f"/projects/{args.id}",
                            query={"confirm_name": args.confirm})
    if status not in (200, 204):
        _fail("delete project", status, body)
    print("project deleted")


def _ids_path(project):
    """Default home for a push id map: backups/push-ids-project-<N>-<UTC>.json."""
    os.makedirs("backups", exist_ok=True)
    stamp = datetime.now(timezone.UTC).strftime("%Y%m%dT%H%M%SZ")
    return os.path.join("backups", f"push-ids-project-{project}-{stamp}.json")


def cmd_push(args):
    conf = api_config(args)
    with open(args.file) as f:
        doc = json.load(f)
    if not isinstance(doc, dict) or "data" not in doc or "version" not in doc:
        raise SystemExit(f"{args.file}: not a GHOST export-format file "
                         f"(needs top-level 'version' and 'data')")
    d = doc.get("data", {})
    print(f"pushing {len(d.get('people', []))} people, {len(d.get('businesses', []))} "
          f"businesses, {len(d.get('relationships', []))} relationships into project "
          f"{args.project} ...", file=sys.stderr)
    status, body = api_call(conf, "POST", "/import", body=doc,
                            query={"project_id": args.project,
                                   "strict": "1" if args.strict else None})
    if status not in (200, 207):
        _fail("import", status, body)
    print(json.dumps(body, indent=2))
    out = args.output or _ids_path(args.project)
    emit(body, out)
    if status == 207:
        errs = body.get("errors") if isinstance(body, dict) else None
        if errs:
            warn(f"import finished with {len(errs)} record error(s); see 'errors' above")
    if isinstance(body, dict) and body.get("ids"):
        print(f"new ids returned for {len(body['ids'])} record(s) (GHOST 3.7+); "
              f"update via PUT /api/<section>/<id>", file=sys.stderr)


def _relate_body(project, st, sid, tt, tid, rtype, note=None, case_id=None, extra=None):
    body = {"project_id": project,
            "source_type": st, "source_id": sid,
            "target_type": tt, "target_id": tid,
            "relationship_type": rtype, "note": note, "case_id": case_id}
    for k, v in (extra or {}).items():
        if v not in (None, ""):
            body[k] = v
    return body


def _person_create_body(project, rec):
    """Map an export-format person record to the PersonCreate schema.

    PersonCreate (OpenAPI v3.5.1) is camelCase except for project_id and
    case_id; deceased is a plain boolean and dateOfDeath is a string or null.
    date_of_birth is validated here too: GHOST skips a person whose birth date
    is not a full date, so a partial value is omitted (with the original kept
    in custom_fields.birth_date_partial).
    """
    body = {
        "firstName": rec.get("first_name") or rec.get("name") or "Unknown",
        "project_id": project,
    }
    raw_dob = rec.get("date_of_birth")
    dob = valid_full_date(raw_dob)
    if raw_dob not in (None, "") and dob is None:
        warn(f"person {rec.get('id', '?')}: date_of_birth {raw_dob!r} is not a full date "
             f"(GHOST requires YYYY-MM-DD and would skip the person); omitted from "
             f"PersonCreate, original kept in custom_fields.birth_date_partial")
        cf = dict(rec.get("custom_fields") or {})
        cf["birth_date_partial"] = str(raw_dob)
        body["custom_fields"] = cf
    optional = {
        "lastName": rec.get("last_name"),
        "patronymic": rec.get("patronymic"),
        "dateOfBirth": dob,
        "category": rec.get("category"),
        "status": rec.get("status"),
        "crmStatus": rec.get("crm_status"),
        "caseName": rec.get("case_name"),
        "case_id": rec.get("case_id"),
        "notes": rec.get("notes"),
        "profilePictureUrl": rec.get("profile_picture_url"),
        "aliases": rec.get("aliases") or None,
        "locations": rec.get("locations") or None,
    }
    for k, v in optional.items():
        if v not in (None, "", []):
            body[k] = v
    if rec.get("deceased"):
        body["deceased"] = True
    dod = valid_full_date(str(rec.get("date_of_death"))) if rec.get("date_of_death") else None
    if dod:
        body["dateOfDeath"] = dod
    return body


def _business_create_body(project, rec):
    """Map an export-format business record to the BusinessCreate schema.

    BusinessCreate (OpenAPI v3.5.1): required name + project_id; no_owner is a
    boolean and trade_names an array of up to 50 strings of <=255 chars.
    """
    body = {
        "name": rec.get("name") or "Unknown",
        "project_id": project,
    }
    optional = {
        "type": rec.get("type"), "industry": rec.get("industry"),
        "address": rec.get("address"), "city": rec.get("city"),
        "state": rec.get("state"), "country": rec.get("country"),
        "postal_code": rec.get("postal_code"),
        "latitude": rec.get("latitude"), "longitude": rec.get("longitude"),
        "phone": rec.get("phone"), "email": rec.get("email"),
        "website": rec.get("website"),
        "owner_person_id": rec.get("owner_person_id"),
        "owner_business_id": rec.get("owner_business_id"),
        "registration_number": rec.get("registration_number"),
        "registration_date": rec.get("registration_date"),
        "status": rec.get("status"), "notes": rec.get("notes"),
        "employees": rec.get("employees") or None,
        "trade_names": rec.get("trade_names") or None,
        "case_id": rec.get("case_id"),
    }
    for k, v in optional.items():
        if v not in (None, "", []):
            body[k] = v
    if rec.get("no_owner"):
        body["no_owner"] = True
    return body


def _ref_endpoint(v, etype, refs):
    """Resolve a relate endpoint: {'ref': name}, 'ref:name', a bare ref name,
    or a plain id."""
    if isinstance(v, dict) and "ref" in v:
        return refs.get(v["ref"], (etype, None))
    if isinstance(v, str) and not v.isdigit():
        key = v[4:] if v.startswith("ref:") else v
        if key in refs:
            return refs[key]
    return (etype, v)


def cmd_prune(args):
    """Apply the deletions (and the preservation part) of a recovery list to the
    LIVE project through the API.

    GHOST cannot change a relationship's endpoints (RelationshipUpdate covers
    only case_id, relationship_type, note), and deleting a record cascades to
    its records. So re-pointed relationships, the 'add' records, and the
    'relate' rows are created FIRST; the dropped records are DELETEd last.

    Applied ops: merge (business/person), delete, add (person/business),
    relate (endpoints may be ids or {'ref': ...} created earlier). 'set' is
    not applied here (no endpoint accepts arbitrary field sets). A full rebuild
    is still cleaner: `clean` the export, `new-project`, `push`."""
    conf = api_config(args)
    project = args.project
    plan = []          # (type, id) to DELETE
    post_rels = []     # relationship bodies to POST before deleting
    emp_updates = {}   # business id -> {"name", "employees"}
    refs = {}          # ref -> (type, id) for relate-after-add

    if args.recovery:
        with open(find_recovery(args.recovery)) as f:
            recovery = json.load(f)
        if project is None:
            project = recovery.get("project_id")
        if project is None:
            raise SystemExit("prune --recovery needs --project or project_id in the recovery list")
        status, export = api_call(conf, "GET", "/export", query={"project_id": project})
        if status != 200:
            _fail("export", status, export)
        data = export.get("data", {})
        rels = data.get("relationships", []) or []
        buses = data.get("businesses", []) or []
        bus_by_id = {b["id"]: b for b in buses}

        seen = {(r.get("source_type"), r.get("source_id"), r.get("target_type"),
                 r.get("target_id"), r.get("relationship_type")) for r in rels}

        for act in recovery.get("actions", []):
            op = act.get("op")
            if op == "merge":
                t = act["type"]
                keep = act["keep"]
                drops = list(act.get("drop", []))
                plan += [(t, d) for d in drops]

                for r in rels:
                    new = dict(r)
                    changed = False
                    if new.get("source_type") == t and new.get("source_id") in drops:
                        new["source_id"] = keep
                        changed = True
                    if new.get("target_type") == t and new.get("target_id") in drops:
                        new["target_id"] = keep
                        changed = True
                    if not changed:
                        continue
                    if new.get("source_type") == new.get("target_type") and \
                       new.get("source_id") == new.get("target_id"):
                        continue  # would become a self-link
                    key = (new.get("source_type"), new.get("source_id"),
                           new.get("target_type"), new.get("target_id"),
                           new.get("relationship_type"))
                    if key in seen:
                        continue
                    seen.add(key)
                    extra = {k: new.get(k) for k in
                             ("confidence", "verification", "valid_from", "valid_to", "evidence")}
                    post_rels.append(_relate_body(
                        project, new["source_type"], new["source_id"],
                        new["target_type"], new["target_id"],
                        new["relationship_type"], new.get("note"), new.get("case_id"), extra))

                if t == "business":
                    kb = bus_by_id.get(keep)
                    if kb is not None:
                        emps = list(kb.get("employees") or [])
                        have = {e.get("person_id") for e in emps if e.get("person_id")}
                        for d in drops:
                            for e in (bus_by_id.get(d, {}).get("employees") or []):
                                if e.get("person_id") not in have:
                                    emps.append(e)
                                    have.add(e.get("person_id"))
                        if emps != (kb.get("employees") or []):
                            emp_updates[keep] = {"name": kb.get("name"), "employees": emps}

            elif op == "delete":
                ids = act.get("ids") or [act.get("id")]
                plan += [(act["type"], i) for i in ids]

            elif op == "add":
                rec = act.get("record") or {}
                _maybe_relate_add(conf, project, act, rec, args, refs)

            elif op == "relate":
                st = act.get("source_type", "person")
                tt = act.get("target_type", "person")
                src = _ref_endpoint(act.get("source"), st, refs)
                dst = _ref_endpoint(act.get("target"), tt, refs)
                if src[1] is None or dst[1] is None:
                    if args.execute:
                        warn(f"relate: unresolved endpoint ({act.get('source')} -> "
                             f"{act.get('target')}); skipped")
                    else:
                        print(f"plan: relate {act.get('relationship_type')} "
                              f"({act.get('source')} -> {act.get('target')}) "
                              f"— endpoints resolve after the add is created")
                    continue
                rows = [(src, dst)]
                if act.get("mirror"):
                    rows.append((dst, src))
                for a, b in rows:
                    key = (a[0], a[1], b[0], b[1], act.get("relationship_type"))
                    if key in seen:
                        continue
                    seen.add(key)
                    extra = {k: act.get(k) for k in
                             ("confidence", "verification", "valid_from", "valid_to", "evidence")}
                    post_rels.append(_relate_body(
                        project, a[0], a[1], b[0], b[1],
                        act.get("relationship_type"), act.get("note"),
                        act.get("case_id"), extra))

            elif op == "set":
                warn(f"set action for {act.get('type')}/{act.get('id')} is not applied by prune "
                     f"(arbitrary field edits go through clean + push)")

    if args.ids:
        for item in args.ids.split(","):
            item = item.strip()
            if not item:
                continue
            t, _, i = item.partition(":")
            plan.append((t.strip(), int(i)))

    if not plan and not post_rels and not emp_updates:
        print("nothing to prune")
        return

    if post_rels:
        print(f"plan: create {len(post_rels)} relationship row(s) on the keepers first")
        for b in post_rels:
            print(f"  + {b['source_type']} {b['source_id']} -> {b['target_type']} "
                  f"{b['target_id']} [{b['relationship_type']}] {b.get('note') or ''}")
    if emp_updates:
        print(f"plan: update employees on {len(emp_updates)} business record(s): "
              f"{sorted(emp_updates)}")
    order = {"relationship": 0, "person": 1, "business": 1, "case": 2, "crypto_wallet": 1}
    plan_sorted = sorted(plan, key=lambda x: (order.get(x[0], 9), str(x[1])))
    print(f"plan: delete {len(plan_sorted)} record(s)")
    for t, i in plan_sorted:
        print(f"  - {t}/{i}")

    if not args.execute:
        print("dry run — nothing sent (add --execute to apply)")
        return

    if args.recovery:
        # create the repaired links and employee lists before removing anything
        for b in post_rels:
            status, body = api_call(conf, "POST", "/relationships", body=b)
            if status not in (200, 201):
                _fail(f"create relationship {b['source_type']} {b['source_id']} -> "
                      f"{b['target_type']} {b['target_id']}", status, body)
        for bid, upd in emp_updates.items():
            status, body = api_call(conf, "PUT", f"/businesses/{bid}", body=upd)
            if status != 200:
                _fail(f"update business {bid} employees", status, body)

    for t, i in plan_sorted:
        ep = TYPE_ENDPOINT.get(t)
        if not ep:
            warn(f"unknown record type {t!r}; skipped")
            continue
        status, body = api_call(conf, "DELETE", f"/{ep}/{i}")
        if status not in (200, 204):
            _fail(f"delete {t}/{i}", status, body)
        print(f"deleted {t}/{i}")


def _maybe_relate_add(conf, project, act, rec, args, refs=None):
    """POST a recovery 'add' action to the matching create endpoint —
    /api/people (PersonCreate) or /api/businesses (BusinessCreate).
    Dry run unless --execute. The new id is stored as refs[act['ref']]."""
    etype = act.get("type") or "person"
    if etype == "business":
        endpoint = "/businesses"
        body = _business_create_body(project, rec)
        label = f"business {body.get('name')}"
    else:
        endpoint = "/people"
        body = _person_create_body(project, rec)
        label = f"person {body.get('firstName')} {body.get('lastName') or ''}".strip()
    if not args.execute:
        print(f"plan: create {label}")
        return None, None
    status, resp = api_call(conf, "POST", endpoint, body=body)
    if status not in (200, 201):
        _fail(f"create {etype}", status, resp)
    new_id = resp.get("id") if isinstance(resp, dict) else None
    print(f"created {label} -> id {new_id}")
    ref = act.get("ref")
    if ref and new_id is not None and refs is not None:
        refs[ref] = (etype, new_id)
        print(f"  ref {ref} = {etype}:{new_id}")
    return status, resp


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


def find_recovery(explicit):
    if explicit:
        return explicit
    env = os.environ.get("GHOST_RECOVERY")
    if env:
        return env
    here = os.path.dirname(os.path.abspath(__file__))
    for d in (os.getcwd(), here):
        p = os.path.join(d, RECOVERY_FILENAME)
        if os.path.isfile(p):
            return p
    raise SystemExit("no recovery list found: pass --recovery PATH or set GHOST_RECOVERY")


def emit(obj, path=None):
    text = json.dumps(obj, indent=2) + "\n"
    if path:
        with open(path, "w") as f:
            f.write(text)
        print(f"wrote {path}", file=sys.stderr)
    else:
        sys.stdout.write(text)


def _api_args(p):
    p.add_argument("--url", help="GHOST base URL (default $GHOST_URL or http://localhost:3001)")
    p.add_argument("--token", help="personal API token (default $GHOST_TOKEN)")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("to-bundle")
    p.add_argument("export")
    p.add_argument("--registry")
    p.add_argument("--project", type=int)
    p.add_argument("-o", "--output")

    p = sub.add_parser("to-ghost")
    p.add_argument("bundle")
    p.add_argument("--registry")
    p.add_argument("--template")
    p.add_argument("--project", type=int)
    p.add_argument("-o", "--output")

    p = sub.add_parser("ingest")
    p.add_argument("source")
    p.add_argument("--template")
    p.add_argument("--project", type=int)
    p.add_argument("-o", "--output")

    p = sub.add_parser("clean")
    p.add_argument("export")
    p.add_argument("--recovery")
    p.add_argument("--project", type=int)
    p.add_argument("-o", "--output")

    p = sub.add_parser("check")
    p.add_argument("export", nargs="?")
    p.add_argument("--prev")
    p.add_argument("--api", action="store_true", help="check the live project via /api/export")
    p.add_argument("--project", type=int)
    p.add_argument("-o", "--output")
    _api_args(p)

    p = sub.add_parser("fetch")
    p.add_argument("--project", type=int)
    p.add_argument("-o", "--output")
    _api_args(p)

    p = sub.add_parser("new-project")
    p.add_argument("--name", required=True)
    _api_args(p)

    p = sub.add_parser("push")
    p.add_argument("file")
    p.add_argument("--project", type=int, required=True)
    p.add_argument("--strict", action="store_true", help="roll the whole import back on any error")
    p.add_argument("-o", "--output", help="write the import response (old->new id map) here; "
                   "default: backups/push-ids-project-N-<timestamp>.json")
    _api_args(p)

    p = sub.add_parser("prune")
    p.add_argument("--recovery")
    p.add_argument("--ids", help="comma list, e.g. person:28,business:7,relationship:60")
    p.add_argument("--project", type=int)
    p.add_argument("--execute", action="store_true", help="apply (default is a dry run)")
    _api_args(p)

    p = sub.add_parser("drop-project")
    p.add_argument("id", type=int)
    p.add_argument("--confirm", required=True, help="the project name, echoed back")
    p.add_argument("--execute", action="store_true")
    _api_args(p)

    args = ap.parse_args()

    if args.cmd == "to-bundle":
        reg = Registry(find_registry(args.registry))
        with open(args.export) as f:
            export = json.load(f)
        emit(bundle_from_ghost(export, reg, args.project), args.output)

    elif args.cmd == "to-ghost":
        reg = Registry(find_registry(args.registry))
        with open(args.bundle) as f:
            bundle = json.load(f)
        template = None
        if args.template:
            with open(args.template) as f:
                template = json.load(f)
        emit(ghost_from_bundle(bundle, reg, template, args.project), args.output)

    elif args.cmd == "ingest":
        with open(args.source) as f:
            src = json.load(f)
        if "data" not in src or "schema_version" in src:
            raise SystemExit("source is not a GHOST export (expected a top-level 'data' "
                             "object); for an investigation bundle use to-ghost")
        template = None
        if args.template:
            with open(args.template) as f:
                template = json.load(f)
        out = ingest(src, template, args.project)
        d = out["data"]
        print(f"ingest: {len(d['people'])} people, {len(d['businesses'])} businesses, "
              f"{len(d['relationships'])} relationships", file=sys.stderr)
        emit(out, args.output)

    elif args.cmd == "clean":
        with open(args.export) as f:
            export = json.load(f)
        with open(find_recovery(args.recovery)) as f:
            recovery = json.load(f)
        emit(clean(export, recovery, args.project), args.output)

    elif args.cmd == "check":
        if args.api:
            conf = api_config(args)
            status, export = api_call(conf, "GET", "/export",
                                      query={"project_id": args.project})
            if status != 200:
                _fail("export", status, export)
        else:
            if not args.export:
                raise SystemExit("check needs an export file, or --api --project N")
            with open(args.export) as f:
                export = json.load(f)
        prev = None
        if args.prev:
            with open(args.prev) as f:
                prev = json.load(f)
        check_export(export, prev)

    elif args.cmd == "fetch":
        cmd_fetch(args)
    elif args.cmd == "new-project":
        cmd_new_project(args)
    elif args.cmd == "drop-project":
        cmd_drop_project(args)
    elif args.cmd == "push":
        cmd_push(args)
    elif args.cmd == "prune":
        cmd_prune(args)


if __name__ == "__main__":
    main()
