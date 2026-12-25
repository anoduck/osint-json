<h1 align="center">Welcome to osint-json 👋</h1>
<p>
  <img alt="Version" src="https://img.shields.io/badge/version-1.2.0-blue.svg?cacheSeconds=2592000" />
  <a href="https://anoduck.mit-license.org" target="_blank">
    <img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-yellow.svg" />
  </a>
</p>

> Stating the obvious, the need for a uniform and standardized OSINT recon json schema.

A portable, hand-editable data format for people-focused investi***REMOVED***tions, plus a toolkit (`ghost.py`) for moving data to
and from [GHOST OSINT CRM](https://github.com/elm1nst3r/GHOST-osint-crm) — by file or by API — and for repairing a
project that has drifted.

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
- **One tool.** One script (`ghost.py`) with subcommands, not a stable of near-duplicate scripts.

## Repository layout

| Path | Purpose |
| --- | --- |
| `schema/investi***REMOVED***tion-bundle-schema.json` | JSON Schema (draft 2020-12) for a bundle: entity records, relation records, identifier, address, evidence. Schema version **1.2**. |
| `schema/predicate-registry.json` | Controlled predicate vocabulary + `adapters.ghost` mappings. The sole authority for any third-party value. |
| `ghost.py` | The toolkit: registry-driven converter (GHOST export ⇄ bundle), importer, recovery/clean, checks, and the API client. Stdlib only, Python 3.9+. |
| `ghost-recovery.json` | Hand-written recovery list for the `***REMOVED***` project rebuild (see [Recovery lists](#recovery-lists)). |
| `justfile` | Task runner recipes for the rebuild sequence (`fetch`, `check`, `clean`, `new-project`, `push`, `drop`). |
| `.env` | Local settings and the API token (not committed — `chmod 600`, list in `.gitignore`). |
| `data/` | Raw data: AI-chat output and other tools' exports. |
| `exports/` | GHOST export files, pulled by `fetch` or the UI. |
| `imports/` | Files generated for import into GHOST (`rebuilt.json`, …). |
| `backups/` | Pre-mutation exports and safety copies. |
| `test-data/` | Optional sample exports and bundles used for local checks. |

> The older `ghost_adapter.py` and `ghost_merge.py` were merged into `ghost.py`; delete them if still present.

---

## The data model

A bundle is a single JSON document:

```json
{
  "schema_version": "1.2",
  "title": "test_case",
  "exported_at": "2026-12-23T04:29:09.000Z",
  "tlp": "GREEN",
  "entities": [ /* nodes */ ],
  "relations": [ /* edges */ ]
}
```

`schema_version` is pinned to `"1.2"`. `ghost.py to-ghost` also accepts bundles marked `"1.0"` or `"1.1"` and upgrades
them in memory: the old `death_date` key on person entities is renamed to `date_of_death`, and the version is set to
1.2 before the conversion runs.

### Entities

Plain and typed — `id`, `type`, `name` are the only required fields. The schema defines a shared `entityBase` and then a
`oneOf` by `type`, so type-specific fields are rejected on the wrong type:

- `person` — may carry `date_of_birth`, `deceased`, `date_of_death`; may **not** carry `trade_names`/`no_owner`.
- `org` — may carry `trade_names`, `no_owner`; may **not** carry `deceased`/`date_of_death`.
- `location`, `asset`, `property`, `wallet`, `wireless_network`, `identifier`, `document`, `event`, `other` — none of the four.

Types align with GHOST's sections.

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
  "deceased": false,
  "date_of_death": null,
  "external_ids": { "ghost_person_id": "2:10" },
  "custom": { "ghost_category": "Person of Interest" }
}
```

```json
{
  "id": "org:2-1",
  "type": "org",
  "name": "Acme Holdings",
  "trade_names": ["Acme Holdings"],
  "no_owner": false
}
```

- **`deceased` / `date_of_death`** (person) — `deceased` is a boolean (default `false`); `date_of_death` is a date string, possibly partial, or null. These are separate from GHOST's investi***REMOVED***tion `status`: "Closed" means the *thread* is closed, not that the person is dead.
- **`trade_names` / `no_owner`** (org) — `trade_names` is an array of trading names / DBAs beyond the registered name; `no_owner` is true when there is no identifiable owner (ownership itself is a relation, not a flag).
- **`date_of_death` matches GHOST's person key** of the same name (camelCased to `dateOfDeath` in the create/update API).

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

No dependencies beyond the Python 3 standard library. The `justfile` recipes additionally use `jq`.

```sh
git clone <your-repo-url> osint-json
cd osint-json
python3 --version        # 3.9 or newer
jq --version             # needed by the justfile only
```

The schema and registry live in `schema/`. To point at them explicitly:

```sh
mkdir -p schema
cp investi***REMOVED***tion-bundle-schema.json schema/
cp predicate-registry.json         schema/
```

### Registry resolution order

`ghost.py` looks for the registry in this order, so it works from any working directory:

1. `--registry PATH`
2. `$GHOST_REGISTRY`
3. `./predicate-registry.json`, then `./registry.json`
4. the directory containing `ghost.py`
5. `<script-dir>/schema/`

---

## The `ghost.py` toolkit

One script, two halves: file operations that work offline, and API operations that need a token. Every subcommand writes with `-o PATH` when given (use that instead of shell `>>`, which is how an earlier `import.json` got corrupted).

### File subcommands

| Command | What it does |
| --- | --- |
| `to-bundle <export>` | GHOST export → investi***REMOVED***tion bundle (registry-driven). Accepts `--project N` to pick one project out of a multi-project export. |
| `to-ghost <bundle>` | Bundle → GHOST import file (new records only). `--template` supplies the envelope (project, `modelOptions`, cases); `--project` overrides the project id. Accepts bundle 1.0/1.1 and upgrades to 1.2. |
| `ingest <ghost-format file>` | A GHOST-shaped file from another tool (e.g. AI-chat output) → GHOST import file. Renumbers ids, rewrites references, skips nameless people with a warning, drops dangling relationships, reuses a template case by name instead of duplicating. `--template`, `--project`, `-o`. |
| `clean <export> --recovery <list>` | Applies a recovery list to an export and writes a complete import file for a **new, empty project**: merges, deletes, sets, adds, relates, then renumbers every id from 1. `-o`. |
| `check <export> [--prev <older export>]` | Reports duplicate people/businesses by name, dangling references, unused cases, case_name mismatches, `deceased`/`date_of_death` inconsistencies, duplicate relationships, mirror pairs sharing one note, isolated people, and a removed/added id diff a***REMOVED***inst an earlier export. |

### API subcommands

The token is never hardcoded. It is read from `--token` or `$GHOST_TOKEN` and sent only as an `Authorization: Bearer ghost_…` header; the base URL is `--url` or `$GHOST_URL` (default `http://localhost:3001`). Never pass the token as a query parameter.

| Command | Endpoint | Notes |
| --- | --- | --- |
| `fetch --project N -o exports/…` | `GET /api/export?project_id=N` | admin. Writes an export file and prints counts. |
| `check --api --project N` | `GET /api/export?project_id=N` | runs the same checks on the live project. |
| `new-project --name "***REMOVED*** v2"` | `POST /api/projects` | admin. Prints the response and the new project id. |
| `push <file> --project N [--strict]` | `POST /api/import?project_id=N` | admin. The file is sent verbatim (it is already export format), ids remapped, links to missing ends skipped. `--strict` rolls back on any error (otherwise best-effort, HTTP 207 with `errors`). |
| `prune --recovery <list> --project N [--execute]` | `POST /relationships`, `PUT /businesses/{id}`, `DELETE …` | Dry-run unless `--execute`. Creates re-pointed links, adds, and relates **before** deleting (see the GHOST warning below). |
| `prune --ids person:28,business:7,relationship:60 --project N [--execute]` | `DELETE` per record | Manual delete list. |
| `drop-project <id> --confirm "<name>" [--execute]` | `DELETE /api/projects/{id}?confirm_name=<name>` | admin. Dry-run unless `--execute`. The project name must be echoed back when the project still has data. |

API validation errors come back as 400 `{"error":"Validation failed","fields":{…}}`; `ghost.py` prints them. Requests are rate-limited at 300/min per IP (fine for a ~150-record prune loop).

### Recovery lists

`ghost-recovery.json` is the **hand-written** input to `clean` and `prune --recovery`; nothing generates it. It is a list of `actions[]` applied in order to one export file:

| `op` | What it does | Fields |
| --- | --- | --- |
| `merge` | collapses duplicate records: moves relationships and business `employees[]` from `drop` ids onto `keep`, then removes the dropped records | `type` (`person`/`business`), `keep`, `drop[]` |
| `delete` | removes a record and any relationship that points at it | `type`, `id` or `ids[]` |
| `add` | inserts a new person or business; `ref` lets later `relate` actions refer to it | `type`, `record{…}`, `ref` |
| `relate` | creates a relationship row; endpoints are an id, or `{"ref": "client"}` | `source`, `target`, `relationship_type`, `note`, optional `mirror`, `case_id` |
| `set` | changes fields on an existing record (e.g. `case_id`) | `type`, `id`, `fields{}` |

Every id in the list refers to the **export you are cleaning**, not to a new project and not to another file's ids. After `clean` renumbers, the same list must not be re-applied to the rebuilt project. The list is a patch for one snapshot, not a description of the project; to reuse it next time, run `check`, append/edit `actions[]`, then dry-run.

`prune --recovery` applies `merge`, `delete`, `add` (person and business), and `relate`; `set` is not applied there (no endpoint accepts arbitrary field edits — use `clean` + `push`). The `add` record is converted to the camelCase `PersonCreate`/`BusinessCreate` body (see the API notes below); `push` needs no conversion because `/api/import` takes export format verbatim.

### `deceased` / `date_of_death` mapping — what the API expects

The OpenAPI v3.5.1 bindings confirm the four recent fields and how they are sent over the API:

- `PersonCreate` / `PersonUpdate` (camelCase except `project_id`, `case_id`): `deceased` (boolean), `dateOfDeath` (string|null), alongside `dateOfBirth`/`date_of_birth`.
- `BusinessCreate` / `BusinessUpdate`: `no_owner` (boolean), `trade_names` (array of ≤50 strings, each ≤255 chars).

The `to-bundle` / `to-ghost` paths use the GHOST export format, whose keys are snake_case (`date_of_death`, `deceased`, `trade_names`, `no_owner`); only the `PersonCreate`/`BusinessCreate` bodies that `prune` builds use the camelCase `dateOfDeath`.

### The `justfile` sequence

The rebuild in five steps, wrapped as recipes. Variables are ALL_CAPS; `.env` is loaded with `set dotenv-load := true`.

```sh
export GHOST_TOKEN='ghost_…'      # after a leading space, so it stays out of history
export GHOST_URL='http://localhost:3001'
```

`.env` needs, at minimum:

```sh
GHOST_URL=http://localhost:3001
GHOST_TOKEN=ghost_...
OLD_PROJ=2
OLD_PROJ_NAME=***REMOVED***
NEW_PROJ_NAME=***REMOVED*** v2
NEW_PROJ_ID=
```

| Step | Run | Does |
| --- | --- | --- |
| 1 | `just fetch` then `just check` | `fetch` from the API into `exports/project-2-<date>.json`, then the duplicate/dangling/case checks |
| 2 | `just clean` | runs step 1 first, applies `ghost-recovery.json` to `imports/rebuilt.json`, and checks the result |
| 3 | `just new-project` | creates the new project (override with `NAME=…`), parses the id out of the response with `jq` and writes `NEW_PROJ_ID` into `.env` |
| 4 | `just push` | imports `imports/rebuilt.json` into `NEW_PROJ_ID` with `--strict`, then `check --api` a***REMOVED***inst the live project |
| 5 | `just drop confirm="<project 2 name>"` | deletes the old project; refuses to run without the echoed name |

`just rebuild` chains fetch → clean → new-project → push/verify in one go. `just prune-dry` / `just prune` are the in-place alternative (dry-run needs no token). `just tunnel` opens an SSH tunnel to a remote GHOST (set `SSH_HOST` in `.env`).

---

## Using the adapter

### 1. Export from GHOST

In GHOST: **Settings → Import / Export → export project** (or all projects), or `just fetch`.

### 2. GHOST export → bundle

```sh
python3 ghost.py to-bundle exports/export.json \
    --registry schema/predicate-registry.json \
    --project 2 \
    -o bundle.json
```

What the conversion does:

- **People → `person` entities.** Names, aliases, date of birth, `deceased`, `date_of_death` (read from either `date_of_death` or `dateOfDeath`), `osint_data` → `identifiers[]`, `locations[]` → `addresses[]`. GHOST's `category`, `status`, `crm_status`, `case_id` and timestamps go into `custom.ghost_*`; the origin id lands in `custom.ghost_person_id`.
- **Businesses → `org` entities**, with embedded `employees[]` metadata folded into the corresponding employment relation's `role`; `trade_names` and `no_owner` are carried when set.
- **Relationships → relation records.** GHOST's undirected links are stored as two mirrored rows; the adapter collapses each pair, keeps the mirror's id in `ghost:mirror_rel_id`, and normalises direction (`employee` from a business is reversed into `employed_by(person, org)`; `employer` becomes `employed_by`).
- **Free-text narrowing.** GHOST's single `family` type is narrowed from the note: "Ex-Wife" → `spouse_of`, "Daughter" → `parent_of`, "Former Employer" on an `other` row → `employed_by`. Anything that cannot be narrowed becomes `relative_of`/`related_to` and is tagged `review:predicate`.
- **Vocabulary drift check.** The adapter compares the registry's connection types a***REMOVED***inst the live `connection_type` values in the export's own `modelOptions` and prints a warning for anything added, renamed or retired on either side. Warnings go to stderr; the bundle is still written.

### 3. Bundle → GHOST

```sh
python3 ghost.py to-ghost bundle.json \
    --registry schema/predicate-registry.json \
    --template exports/export.json \
    -o imports/ghost-import.json
```

- `--template` supplies an existing GHOST export as the envelope skeleton (project id, `modelOptions`, cases). **The template is an envelope only** — its records are never copied into the output, because GHOST's importer appends; echoing them would duplicate everything already in the project. Omit `--template` for a minimal v1.5 envelope.
- Entities get sequential ids above the current maximum; `bundle_id` is stored in `custom_fields` so a later re-import can be matched.
- Predicates with no GHOST connection type are exported as `other` with the predicate name in the note, and a warning is printed. Symmetric predicates are re-mirrored as two reversed rows.
- Every unmapped entity type, identifier kind or predicate produces a warning on stderr — nothing is dropped silently.
- Person records always carry `deceased` and `date_of_death`; business records always carry `trade_names` (default `[]`) and `no_owner` (default `false`).

Import the result in GHOST under **Settings → Import / Export**, or `just push` it through `POST /api/import`.

### What GHOST's import actually does

Learned the hard way on project 2, and now documented:

- **Import appends.** It ignores the `id` values in the file, assigns its own, and has no update-in-place path. Re-importing a file that includes existing records creates duplicates. This is why the template is envelope-only.
- **A bad record is skipped individually** (since GHOST v3.4.1), not the whole file, and the skipped records are listed on the import screen. A nameless person is rejected — and relationships pointing at it are dropped with it. `ingest` skips nameless people with a warning instead of letting GHOST do it silently.
- **The API cannot re-point a relationship.** `RelationshipUpdate` covers only `case_id`, `relationship_type`, `note`. In-place cleanup therefore POSTs a corrected relationship and DELETEs the old row; deleting a record cascades to its links. `prune` creates the repaired links and employee lists *before* deleting anything.
- **List/export rows return ids and timestamps** even though the UI never shows them, so cleanup by id is reliable when done through the API. There is no bulk delete for people, businesses or relationships (only wireless networks), so pruning is one DELETE per record. `POST /api/people/bulk-delete` exists for people only.

---

## Changelog

### 1.2 — 2026-12-25
- **Schema `1.2`**: renamed `death_date` → `date_of_death` on person entities to match GHOST; added `deceased` (person), `trade_names` and `no_owner` (org); split the single entity definition into `$defs/entityBase` plus a `oneOf` by `type` so those four fields are forbidden on the wrong type; `$id` → `investi***REMOVED***tion-bundle-1.2.json`; `schema_version` const → `"1.2"`.
- **`ghost.py`**: bundle 1.0/1.1 accepted and upgraded in memory to 1.2 (mapping `death_date` → `date_of_death`); the four fields pass through both directions; `clean` defaults include them; `check` reports `deceased=false` on notes that suggest death and `deceased=true` without a date.
- **OpenAPI v3.5.1 alignment**: `prune`'s `PersonCreate`/`BusinessCreate` bodies now send `deceased` / `dateOfDeath` and `trade_names` / `no_owner`; business `add` actions are posted to `/api/businesses`; `relate` actions resolve `{"ref": …}` endpoints.

### 1.1 — 2026-12-24
- **`ghost.py` merged**: `ghost-adapter.py` and `ghost-merge.py` combined into one entry point. The merge's template-echo bug (re-importing existing records) was fixed in `ingest`; nameless people are skipped with a warning.
- **New subcommands**: `clean` (export + recovery list → rebuilt import file), `check` (duplicates, dangling refs, unused cases, mirror notes, isolation, diff vs an earlier export), and the API client `fetch` / `new-project` / `push` / `prune` / `drop-project` / `check --api`.
- **Recovery lists**: external, hand-written `ghost-recovery.json` (`merge`, `delete`, `add`, `relate`, `set`), reusable across rebuilds.
- **`justfile`**: five-step rebuild sequence, all-caps variables, `set dotenv-load := true`, `jq` for id extraction, hidden `_store-new-proj` writes `NEW_PROJ_ID` to `.env`, `tunnel` recipes.
- **API**: personal-token `Bearer ghost_…` auth, token never hardcoded (only `$GHOST_TOKEN`/`--token`).

### 1.0 — 2026-12-23
- Initial schema: entity/relation bundle format, predicate registry (v1.1, 26 predicates), `ghost_adapter.py` (`to-bundle` / `to-ghost`), registry-driven GHOST mapping with drift detection.

---

## Design notes and limits

- **The registry is the sole authority for GHOST values.** No GHOST option strings appear in the adapter's code; connection types, identifier maps, location types, direction fixes and note rules are all read from `adapters.ghost`.
- **What still lives in code:** the structural shape of GHOST's envelope — that a relationship row has `source_type/source_id/target_type/target_id`, that a person has `first_name` and `last_name`. If GHOST renamed a field, that is a code change; if GHOST adds or renames an option *value*, it is a registry edit plus a warning if you miss it.
- **Privately held data.** Bundles can contain `tlp` markings; they are records, not encryption. Treat every bundle at the classification of its most restrictive record.
- **Sources of record.** GHOST's export contains notes and aliases; an alias written as an insult will travel into the bundle verbatim. Clean records in GHOST before exporting anything meant to be shared.
- **Not yet validated by import.** The `to-ghost` direction writes a GHOST-shaped envelope and assigns sequential ids; confirm with one entity and one relation before a bulk load, since GHOST validates on import.
- **Addresses.** GHOST stores `country` as free text and the bundle permits either a name or an ISO 3166-1 alpha-3 code; `kind` values follow GHOST's `location_type` options.
- **Mirror-pair notes still read the same in both directions** (`Daughter` on both rows, etc.), so a query that walks edges gets the kinship backwards half the time; `check` reports how many such pairs exist, and it is not yet fixed automatically.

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
