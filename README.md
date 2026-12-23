<h1 align="center">Welcome to osint-json 👋</h1>
<p>
  <img alt="Version" src="https://img.shields.io/badge/version-0.0.1-blue.svg?cacheSeconds=2592000" />
  <a href="https://anoduck.mit-license.org" target="_blank">
    <img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-yellow.svg" />
  </a>
</p>

> Stating the obvious, the need for a uniform and standardized OSINT recon json schema.

A portable, hand-editable data format for people-focused investi***REMOVED***tions, plus an adapter for moving data to and from
[GHOST OSINT CRM](https://github.com/elm1nst3r/GHOST-osint-crm). 

The format is built around one idea: **the relationship is the record**. Entities hold what is true of a person or
or***REMOVED***nisation in itself; everything that is true of a specific pairing — role, tenure, basis, strength — is a first-class
relation record that answers *who, what, how, why, and how strongly*.

---

## Goals

- **Relationships first.** Every link carries its own evidence, rationale, confidence, verification status and corroboration count. Nothing is implicit in a free-text note.
- **Portable.** One bundle file can move between investi***REMOVED***tive tools. Stable, namespace-prefixed IDs (`person:2-19`, `org:2-1`) make re-import an update rather than a duplicate.
- **Hand-editable.** Flat keys, snake_case, optional fields — a record can be fixed in a text editor without reading a manual.
- **Single source of truth.** The predicate registry defines the controlled vocabulary *and* every external-tool mapping. When GHOST adds, renames or retires a value, you edit one JSON file; the adapter picks it up with no code change.
- **Adaptable by design.** GHOST is under active development. The adapter detects vocabulary drift a***REMOVED***inst the live export and warns loudly rather than silently mis-mapping.

## Repository layout

| File | Purpose |
| --- | --- |
| `schema/investi***REMOVED***tion-bundle.schema.json` | JSON Schema (draft 2020-12) for a bundle: entity records, relation records, identifier, address, evidence. |
| `schema/predicate-registry.json` | Controlled predicate vocabulary + `adapters.ghost` mappings. The sole authority for any third-party value. |
| `ghost_adapter.py` | Registry-driven converter: GHOST export ⇄ bundle. Stdlib only, Python 3.9+. |
| `test-data/` | Optional sample exports and bundles used for local checks. |

---

## The data model

A bundle is a single JSON document:

```json
{
  "schema_version": "1.0",
  "title": "test_case",
  "exported_at": "2026-12-23T04:29:09.000Z",
  "tlp": "GREEN",
  "entities": [ /* nodes */ ],
  "relations": [ /* edges */ ]
}
```

### Entities

Plain and typed — `id`, `type`, `name` are the only required fields. Types align with GHOST's sections: `person`, `org`, `location`, `asset`, `property`, `wallet`, `wireless_network`, `identifier`, `document`, `event`, `other`.

```json
{
  "id": "person:2-10",
  "type": "person",
  "name": "John Doe",
  "first_name": "John",
  "last_name": "Doe",
  "aliases": [],
  "identifiers": [
    { "kind": "email", "value": "j.doe@example.com", "source": "platform profile" }
  ],
  "addresses": [
    {
      "kind": "primary_residence",
      "line": "Sesame St.",
      "city": "New York City",
      "region": "NY",
      "postal_code": "10023",
      "country": "USA",
      "latitude": 40.785091,
      "longitude": -73.968285
    }
  ],
  "external_ids": { "ghost_person_id": "2:10" },
  "custom": { "ghost_category": "Person of Interest" }
}
```

Dates may be partial (`1979`, `2016-03`, `2016-03-14`) — precision is carried by the string. `collected_at` is always a full RFC 3339 timestamp. `custom` is an escape hatch for tool-specific values and is explicitly *not* portable.

### Relations

```json
{
  "id": "rel:ghost-2-28",
  "from": "person:2-11",
  "to": "person:2-2",
  "predicate": "spouse_of",
  "role": "Ex-Wife",
  "valid_from": "1998",
  "valid_to": "2011",
  "evidence": [
    {
      "kind": "court_record",
      "source": "County Superior Court",
      "url": "https://example.gov/case/123",
      "collected_at": "2026-12-22T09:29:59Z",
      "excerpt": "Divorce decree filed 2011.",
      "supports": "yes"
    }
  ],
  "rationale": "Decree names both parties and dissolution date.",
  "confidence": 90,
  "verification": "corroborated",
  "corroboration": 2,
  "context": "ghost:case_id=2",
  "tlp": "GREEN",
  "tags": ["ghost:type=family"]
}
```

How each question is answered:

| Question | Fields |
| --- | --- |
| **Who** | `from`, `to` — entity IDs; direction follows the predicate's definition |
| **What** | `predicate` (controlled term) + `role` (qualifier for this instance) |
| **How** | `evidence[]` — one object per independent source, each with kind, source, URL, collection date and excerpt |
| **Why** | `rationale` (why the evidence yields this link) + `context` (case or hypothesis) |
| **How strongly** | `confidence` (0–100 a***REMOVED***inst a published rubric), `verification` (`unverified` / `corroborated` / `disputed` / `refuted`), `corroboration` (count of independent sources) |

Direction is stored once. `director_of` has `inverse: has_director`; symmetric predicates (`spouse_of`, `associate_of`, `same_as`) declare `symmetric: true` and mirror themselves.

### The predicate registry

`predicate-registry.json` is the controlled vocabulary. Each predicate defines its inverse, symmetry, transitive behaviour, allowed `from`/`to` entity types, a confidence ceiling for associative evidence, and typical evidence kinds.

- **Unknown terms are handled, not guessed.** An unmapped source value becomes `related_to`, the original term moves to `role`, confidence is capped at 40, and the record is tagged for review.
- **Confidence rubric** (in the schema): 0–20 speculation; 21–50 plausible/unverified; 51–80 probable, one credible source; 81–100 primary document or two or more independent sources.
- **Associative cap.** Evidence that is only `shared_identifier`, `co_location` or `inference` cannot exceed the predicate's `confidence_cap` — a co-location-only `met_with` tops out at 60.

---

## Install

No dependencies beyond the Python 3 standard library.

```sh
git clone <your-repo-url> investi***REMOVED***tion-bundles
cd investi***REMOVED***tion-bundles
python3 --version        # 3.9 or newer
```

Put the two schema files where the adapter can find them, or tell it explicitly:

```sh
mkdir -p schema
cp investi***REMOVED***tion-bundle.schema.json schema/
cp predicate-registry.json         schema/
```

### Registry resolution order

The adapter looks for the registry in this order, so it works from any working directory:

1. `--registry PATH`
2. `$GHOST_REGISTRY`
3. `./predicate-registry.json`, then `./registry.json`
4. the directory containing `ghost_adapter.py`
5. `<script-dir>/schema/`

---

## Using the adapter

### 1. Export from GHOST

In GHOST: **Settings → Import / Export → export project** (or all projects). The export is a JSON file carrying records and the links between them.

### 2. GHOST export → bundle

```sh
python3 ghost_adapter.py to-bundle export.json \
    --registry schema/predicate-registry.json \
    --project 2 \
    > bundle.json
```

What the conversion does:

- **People → `person` entities.** Names, aliases, date of birth, `osint_data` → `identifiers[]`, `locations[]` → `addresses[]`. GHOST's `category`, `status`, `crm_status`, `case_id` and timestamps go into `custom.ghost_*`; the origin id lands in `custom.ghost_person_id`.
- **Businesses → `org` entities**, with embedded `employees[]` metadata folded into the corresponding employment relation's `role`.
- **Relationships → relation records.** GHOST's undirected links are stored as two mirrored rows; the adapter collapses each pair, keeps the mirror's id in `ghost:mirror_rel_id`, and normalises direction (`employee` from a business is reversed into `employed_by(person, org)`; `employer` becomes `employed_by`).
- **Free-text narrowing.** GHOST's single `family` type is narrowed from the note: "Ex-Wife" → `spouse_of`, "Daughter" → `parent_of`, "Former Employer" on an `other` row → `employed_by`. Anything that cannot be narrowed becomes `relative_of`/`related_to` and is tagged `review:predicate`.
- **Vocabulary drift check.** The adapter compares the registry's connection types a***REMOVED***inst the live `connection_type` values in the export's own `modelOptions` and prints a warning for anything added, renamed or retired on either side. Warnings go to stderr; the bundle is still written.

### 3. Bundle → GHOST

```sh
python3 ghost_adapter.py to-ghost bundle.json \
    --registry schema/predicate-registry.json \
    --template export.json \
    > ghost-import.json
```

- `--template` supplies an existing GHOST export as the envelope skeleton (project id, `modelOptions`, cases). Omit it to get a minimal v1.5 envelope.
- Entities get sequential ids above the current maximum; `bundle_id` is stored in `custom_fields` so a later re-import can be matched.
- Predicates with no GHOST connection type are exported as `other` with the predicate name in the note, and a warning is printed. Symmetric predicates are re-mirrored as two reversed rows.
- Every unmapped entity type, identifier kind or predicate produces a warning on stderr — nothing is dropped silently.

Import the result in GHOST under **Settings → Import / Export**.

### 4. Example: the `tater_tots` project

A***REMOVED***inst the 12-person / 3-business export from project 2, `to-bundle` produces 15 entities and 23 relations from 33 relationship rows (10 mirrors collapsed), including:

- `employed_by(Robinson, Ruiz)` and `employed_by(Weldon, Friar)` / `(Ruiz, Smith)` from the two "Former Employer" notes
- `spouse_of(Robinson, Davis)` (ex-wife, flagged for review)
- `parent_of(Charles Davis, Maria Davis)`
- `relative_of(Charles Davis, Robinson)` for the former son-in-law link

### Editing and validating

Correct records by hand in any editor. To validate a bundle a***REMOVED***inst the schema (requires the `jsonschema` package, which the adapter itself does not):

```sh
python3 -c "import json, jsonschema, sys; \
  s=json.load(open('schema/investi***REMOVED***tion-bundle.schema.json')); \
  d=json.load(open('bundle.json')); \
  jsonschema.validate(d, s); print('valid')"
```

To add a new predicate or change a GHOST mapping, edit `registry.json` only — then re-run the adapter. If you add a predicate, give it an `inverse` and a `symmetric` flag so the adapter can derive its reverse direction.

---

## Design notes and limits

- **The registry is the sole authority for GHOST values.** No GHOST option strings appear in the adapter's code; connection types, identifier maps, location types, direction fixes and note rules are all read from `adapters.ghost`.
- **What still lives in code:** the structural shape of GHOST's envelope — that a relationship row has `source_type/source_id/target_type/target_id`, that a person has `first_name` and `last_name`. If GHOST renamed a field, that is a code change; if GHOST adds or renames an option *value*, it is a registry edit plus a warning if you miss it.
- **Privately held data.** Bundles can contain `tlp` markings; they are records, not encryption. Treat every bundle at the classification of its most restrictive record.
- **Sources of record.** GHOST's export contains notes and aliases; an alias written as an insult will travel into the bundle verbatim. Clean records in GHOST before exporting anything meant to be shared.
- **Not yet validated by import.** The `to-ghost` direction writes a GHOST-shaped envelope and assigns sequential ids; confirm with one entity and one relation before a bulk load, since GHOST validates on import.
- **Addresses.** GHOST stores `country` as free text and the bundle permits either a name or an ISO 3166-1 alpha-3 code; `kind` values follow GHOST's `location_type` options.

## Author

👤 **Anoduck, The Anonymous Duck**

* Website: http://anoduck.github.io
* Github: [@anoduck](https://github.com/anoduck)

## Show your support

Give a ⭐️ if this project helped you!

## 📝 License

Copyright © 2026 [Anoduck, The Anonymous Duck](https://github.com/anoduck).<br />
This project is [MIT](https://anoduck.mit-license.org) licensed.

***
_This README was generated with ❤️ by [readme-md-generator](https://github.com/kefranabg/readme-md-generator)_
