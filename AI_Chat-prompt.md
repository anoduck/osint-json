# AI chat prompt — export investi***REMOVED***tion data as GHOST import JSON (format 1.6)

Paste this whole message into the web chat whose earlier turns hold the material. At the bottom, paste the notes/facts you want exported (or say "export everything we covered above").

---

You are extracting structured records from an investi***REMOVED***tion chat for **GHOST OSINT CRM** (import format 1.6).

Output **one JSON document only** — no markdown fences, no commentary before or after it. It must parse with `json.loads`. If the output would be too long for one message, stop at a clean object boundary and continue in your next message without repeating or dropping records.

## Envelope

```json
{
  "version": "1.6",
  "exportDate": "YYYY-MM-DDTHH:MM:SS.000Z",
  "scope": "project",
  "data": {
    "projects": [{ "id": "PROJECT-SLUG", "name": "Human project name", "description": null, "status": "active", "allow_cross_linking": false, "icon": null, "created_at": "YYYY-MM-DDTHH:MM:SS.000Z" }],
    "people": [],
    "businesses": [],
    "relationships": [],
    "cases": [],
    "modelOptions": []
  }
}
```

Leave `cryptoWallets`, `properties`, `assets`, `transactions`, `wirelessNetworks`, `osintRecords`, `tools`, `todos`, `customFields`, `travelHistory` out unless you have data for them.

## IDs

- People: integers starting at **100** (100, 101, 102 …).
- Businesses: integers starting at **100** (a separate sequence).
- Relationships: integers starting at **1000**.
- Every `project_id` is the project's `id`. Every `source_id` / `target_id` must be an existing person or business `id`.

## People (`data.people[]`)

Every person MUST have a non-empty `first_name` — use a placeholder such as `"Client"` with an explanatory note if the name is withheld. A nameless record is rejected and its relationships are dropped.

```json
{
  "id": 100,
  "first_name": "Jane",
  "last_name": "Doe",
  "patronymic": null,
  "aliases": [],
  "date_of_birth": null,
  "deceased": false,
  "date_of_death": null,
  "category": "Person of Interest",
  "status": "Being Investi***REMOVED***ted",
  "crm_status": null,
  "case_name": null,
  "profile_picture_url": null,
  "notes": "What is known, with source and confidence wording preserved.",
  "osint_data": [
    { "type": "Email", "value": "jane@example.com", "notes": "per filing" }
  ],
  "attachments": [],
  "connections": [],
  "locations": [
    { "type": "primary_residence", "label": "", "address": "12 Main St", "city": "***REMOVED***", "state": "***REMOVED***", "postal_code": "***REMOVED***", "country": "USA", "latitude": null, "longitude": null, "notes": "" }
  ],
  "custom_fields": {},
  "created_at": "YYYY-MM-DDTHH:MM:SS.000Z",
  "updated_at": "YYYY-MM-DDTHH:MM:SS.000Z",
  "project_id": "PROJECT-SLUG",
  "case_id": null
}
```

Rules:
- `date_of_birth`: **a complete date `YYYY-MM-DD` or `null`**. NEVER a bare year or year-month — GHOST skips a person whose birth date is not a full date. If only a year is known, put it in `notes` ("born 1979").
- `date_of_death`: `YYYY-MM-DD` or `null`. Set `deceased: true` for a deceased person; do NOT use `status: "Closed"` for death (Closed means the investi***REMOVED***tion thread is closed).
- `status`: `"Being Investi***REMOVED***ted"`, `"Closed"`, or `null`.
- `category`: `"Person of Interest"`, `"Related to Person of Interest"`, `"Victim"`, `"Client"`, `"Other"`, or `null`.
- `osint_data[].type`: one of `Email`, `Phone`, `Social Media`, `Website`, `Username`, `IP Address`, `Vehicle`, `Financial`, `Document ID`, `Other` (exact capitalisation).
- `locations[].type`: `primary_residence`, `holiday_home`, `work`, `favorite_hotel`, `yacht_location`, `other`.
- `connections`: always `[]` — links go only in `data.relationships`.
- `notes`: preserve words like "alleged", "unverified", "stated by user", "per obituary" verbatim. Never promote an alle***REMOVED***tion to a fact.

## Businesses (`data.businesses[]`)

```json
{
  "id": 100,
  "name": "Acme Holdings LLC",
  "type": "Company",
  "industry": "Real Estate",
  "address": null, "city": null, "state": null, "country": null, "postal_code": null,
  "latitude": null, "longitude": null,
  "phone": null, "email": null, "website": null,
  "owner_person_id": null,
  "owner_business_id": null,
  "registration_number": null,
  "registration_date": null,
  "status": "active",
  "employees": [],
  "trade_names": [],
  "no_owner": false,
  "notes": "",
  "created_at": "YYYY-MM-DDTHH:MM:SS.000Z",
  "updated_at": "YYYY-MM-DDTHH:MM:SS.000Z",
  "project_id": "PROJECT-SLUG",
  "case_id": null
}
```

Rules:
- `type`: `"Company"` or `"Government"`.
- `status`: `"active"` or `"terminated"`.
- `trade_names`: array of alternate / DBA names (may be `[]`).
- `no_owner`: `true` only when there is no identifiable owner (e.g. an authority), else `false`.
- `owner_person_id` / `owner_business_id`: the id of the owner when known — and ALSO add the matching `owner` relationship below (links are taken only from `data.relationships`).

## Relationships (`data.relationships[]`)

**One row per link — do not mirror** (do not add the reverse row). A link is stored once and shows on both sides.

```json
{
  "id": 1000,
  "project_id": "PROJECT-SLUG",
  "case_name": null,
  "source_type": "business",
  "source_id": 100,
  "target_type": "person",
  "target_id": 100,
  "relationship_type": "employee",
  "note": "***REMOVED*** (per county site).",
  "confidence": 80,
  "verification": "unverified",
  "valid_from": null,
  "valid_to": null,
  "evidence": [
    { "source": "***REMOVED*** website", "url": "https://example.gov/staff", "date": "2026-12", "note": "Lists ***REMOVED*** as ***REMOVED***.", "contradicts": false }
  ],
  "created_at": "YYYY-MM-DDTHH:MM:SS.000Z",
  "updated_at": "YYYY-MM-DDTHH:MM:SS.000Z"
}
```

`source_type` / `target_type`: `"person"` or `"business"`.

`relationship_type` — use the most specific type that fits:
- Family: `parent`, `child`, `spouse`, `sibling`, `partner`, `guardian`, `ward`, or general `family` (cousin, in-law, "relative").
- Social: `friend`, `enemy`, `associate`.
- Professional: `employer`, `employee`, `board_member`.
- Ownership: `owner`.
- Process/alle***REMOVED***tion: `suspect`, `witness`, `victim`.
- Anything else: `other`.

**Direction — the rule: `relationship_type` says what the TARGET is to the SOURCE.**
- `parent` from A to B = **B is A's parent**. `child` from A to B = **B is A's child**. Write one, not both.
- `employer` from A to B = B is A's employer. `employee` from A to B = B is A's employee. For a business employing a person: **business → person** (`source` = business, `target` = person), type `employee` or `board_member` for decision makers. Do NOT also add the person's side.
- `guardian` from A to B = B is A's guardian; `ward` from A to B = B is A's ward.
- `owner`: a person owning a business is written **business → person** (target person is the owner). **Exception:** when a business owns another business, the row goes **owner → owned** (`source` = owner business, `target` = the business owned).
- `spouse`, `sibling`, `partner`, `friend`, `enemy`, `associate`, `family`: order does not matter — one row, any direction.
- `suspect`, `witness`, `victim`: the target is the suspect / witness / victim with respect to the source.
- `note`: role, dates, source and confidence wording that doesn't fit the structured fields ("Former Employer", "Ex-Wife (divorce 2011)", "stated by user; unverified").

**Evidence on the link (format 1.6):**
- `confidence`: whole number 0–100 — 0–20 speculation; 21–50 plausible/unverified; 51–80 probable, one credible source; 81–100 primary document or ≥2 independent sources. Use `null` if you can't judge.
- `verification`: one of `unverified`, `confirmed`, `disputed`, `refuted`. Default `unverified`; `confirmed` only with strong corroboration; `disputed` if sources disagree; `refuted` if evidence contradicts the link.
- `valid_from` / `valid_to`: when the link held — partial dates allowed (`"1998"`, `"1998-06"`, `"1998-06-15"`). E.g. employment tenure, marriage years.
- `evidence`: list, one entry per independent source:
  - `source` (required): the publication, register or person, ≤500 chars;
  - `url` (optional);
  - `date`: when the source says so (partial date OK);
  - `note`: what it says, e.g. the quote, ≤5000 chars;
  - `contradicts`: `true` when the entry speaks **a***REMOVED***inst** the link, else `false`.
- Where the chat only says "alleged by client; unverified", set `verification: "unverified"`, a low `confidence`, and say in `note` who alleges it — don't invent evidence.

## Cases (`data.cases[]`)

Only if the material names an investi***REMOVED***tion or case, e.g.:
```json
{ "id": 1, "project_id": "PROJECT-SLUG", "case_name": "Name", "status": "active", "description": null }
```
Reference it on records with `case_name` (and `case_id` on people/businesses).

## Discipline

- Do not invent dates, numbers, names, roles, relationship types or evidence. If the source does not state it, leave the field `null` / omit it and say so in `notes`.
- Keep qualifiers ("alleged", "unverified", "believed", "per obituary") verbatim in `notes` and in relationship notes.
- Never put commentary in `aliases` — aliases are names only.
- If a fact fits only loosely into a type, choose `other`/`associate` and explain in `note`.

---

## Optional — format 1.7 (`onlineAccounts`)

GHOST 3.8+ accepts a top-level `data.onlineAccounts` list (set `"version": "1.7"`). Use it when the chat clearly describes social-media accounts: `platform`, `url`, `username`, `platform_user_id`, `person_id` / `business_id` (owner), `display_name`, `status` (`active`/`private`/`suspended`/`deleted`/`unknown`), `created_on`, `first_seen`, `last_seen`, `last_checked` (full or partial dates), `confidence`, `verification`, `evidence`, `previous_usernames` ([{ "username", "until" }]), `linked_email`, `linked_phone`, `notes`. Otherwise leave it out and keep usernames in `osint_data` as `Social Media`.
