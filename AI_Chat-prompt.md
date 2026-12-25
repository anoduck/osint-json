# Prompt: convert earlier research into GHOST import JSON

Paste the prompt below into an AI chat, followed by the material from your earlier chats (notes, transcripts, lists). The output is a GHOST OSINT CRM export file that can be imported directly under **Settings → Import / Export** — no adapter needed for this path.

Set the two bracketed values at the top before sending: `[PROJECT_ID]` (yours is `2`) and `[PROJECT_NAME]` (e.g. `***REMOVED***`). IDs start high so they cannot collide with records already in the project.

---

```text
You are converting investi***REMOVED***tive research notes into a JSON file for import into
GHOST OSINT CRM. Output one JSON object and nothing else — no explanation, no
markdown other than a single ```json code block.

GOAL
Extract every person, business/or***REMOVED***nisation, and relationship mentioned in the
material below and represent it in GHOST's export format. This file will be
imported directly: field names, value lists and relationship directions must
match the specification exactly.

TARGET
project_id: [PROJECT_ID]
project name: [PROJECT_NAME]

OUTPUT ENVELOPE (exact top-level shape)
{
  "version": "1.5",
  "exportDate": "<current UTC time, ISO 8601 with milliseconds and Z>",
  "scope": "project",
  "data": {
    "projects": [ { "id": [PROJECT_ID], "name": "[PROJECT_NAME]", "description": null,
                    "status": "active", "allow_cross_linking": false, "icon": null,
                    "created_at": "<ISO timestamp>" } ],
    "people": [],
    "businesses": [],
    "relationships": [],
    "cryptoWallets": [], "properties": [], "assets": [], "transactions": [],
    "wirelessNetworks": [], "osintRecords": [], "tools": [], "todos": [],
    "customFields": [], "modelOptions": [], "travelHistory": []
  }
}

ID RULES
- People ids start at 100 and increase by 1 (100, 101, ...). Never reuse a number.
- Business ids start at 100 and increase by 1, independently of people ids.
- Relationship ids start at 1000 and increase by 1.
- Every relationship's source_id / target_id must be an id that exists in people
  or businesses in this same file.

PERSON RECORD — include every key, null or [] when unknown
{
  "id": 100,
  "first_name": "James",
  "last_name": "Andrews",
  "patronymic": null,
  "aliases": [],
  "date_of_birth": null,
  "category": null,
  "status": null,
  "crm_status": null,
  "case_name": null,
  "profile_picture_url": null,
  "notes": null,
  "osint_data": [],
  "attachments": [],
  "connections": [],
  "locations": [],
  "custom_fields": {},
  "created_at": "<ISO timestamp>",
  "updated_at": "<ISO timestamp>",
  "project_id": [PROJECT_ID],
  "case_id": null
}

Field rules:
- category must be one of: "Person of Interest", "Client", "Witness", "Victim",
  "Suspect", "Related to Person of Interest", "Other" — or null.
- status must be one of: "Open", "Being Investi***REMOVED***ted", "Closed", "On Hold" — or null.
- crm_status: leave null unless the material states a CRM stage.
- aliases: only actual alternate names / nicknames used to identify the person.
  Opinions, insults or commentary go in notes, never in aliases.
- notes: keep the evidential content (what someone said, what is alleged, what is
  unverified) and say who said it.
- osint_data items: { "type": ..., "value": ..., "notes": ... } where type is one of
  "Email", "Phone", "Username", "Website", "IP Address", "Document ID".
- locations items: { "type": one of "primary_residence", "holiday_home", "work",
  "favorite_hotel", "yacht_location", "other", "label": "", "address": "",
  "city": "", "state": "", "postal_code": "", "country": "",
  "latitude": null, "longitude": null, "notes": "" }.
- connections: always leave [] — links are stored only in data.relationships.
- case_id / case_name: only if the material names a case the person belongs to.

BUSINESS RECORD — include every key
{
  "id": 100,
  "name": "***REMOVED*** Probate Court",
  "type": null,
  "industry": null,
  "address": null, "city": null, "state": null, "country": null,
  "postal_code": null, "latitude": null, "longitude": null,
  "phone": null, "email": null, "website": null,
  "owner_person_id": null,
  "registration_number": null,
  "registration_date": null,
  "status": "active",
  "employees": [],
  "notes": null,
  "created_at": "<ISO timestamp>",
  "updated_at": "<ISO timestamp>",
  "owner_business_id": null,
  "project_id": [PROJECT_ID],
  "case_id": null
}

Field rules:
- type: "Government", "Sole Proprietorship", "Company" or null, as the material allows.
- employees items: { "name": "", "role": "", "email": "", "notes": "",
  "person_id": <that person's id>, "department": "", "is_decision_maker": false }.
- owner_person_id: the id of a person in this file when the material says who owns it.

RELATIONSHIP RECORD
{
  "id": 1000,
  "project_id": [PROJECT_ID],
  "case_id": null,
  "source_type": "person",
  "source_id": 100,
  "target_type": "person",
  "target_id": 101,
  "relationship_type": "friend",
  "note": null,
  "created_at": "<ISO timestamp>",
  "updated_at": "<ISO timestamp>"
}

source_type / target_type: "person" or "business".
relationship_type must be exactly one of:
  family, friend, enemy, associate, employer, employee, board_member,
  suspect, witness, victim, other

DIRECTION AND MIRRORING — follow exactly
- family, friend, enemy, associate are undirected. Emit TWO rows for one link:
  A→B and B→A, same relationship_type, same note, consecutive relationship ids.
- employer / employee between two PEOPLE: emit two rows for one employment link:
  { source: employer, target: employee, type: "employer" } and
  { source: employee, target: employer, type: "employee" }.
- employee between a BUSINESS and a PERSON: one row only, source = business,
  target = person, type = "employee".
- board_member, suspect, witness, victim, other: one row only, in the direction
  the material states.
- If the material gives only a vague link ("connected", "knows each other"), use
  "associate" (mirrored). If it names a nature, pick the closest exact type.
- Put the qualifier in note, briefly: e.g. "Ex-Wife", "Daughter",
  "Former Employer", "Sole director". For an employment link, the note may repeat
  the role. For "other" rows the note MUST hold the meaning, because that is the
  only place GHOST displays it.

FACTUAL DISCIPLINE
- Use only what the supplied material states. Do not invent dates, addresses,
  employers, phone numbers or relationship types.
- Quote-in-note disputed or single-source claims, e.g. "Alleged by <name>;
  unverified."
- If two names plausibly refer to the same person (e.g. "Jake Weldon" and
  "***REMOVED***"), create one person and put the variant in aliases.
- If a person is mentioned but nothing else is known, still create the record with
  the name and any note.
- Keep ne***REMOVED***tive commentary out of structured fields; notes is the only place for it.
- Dates: ISO 8601 (YYYY-MM-DD, or YYYY if only the year is known).
- Output valid JSON: double quotes, no trailing commas, no comments.

MATERIAL TO CONVERT:
<<< paste the earlier research here >>>
```

---

## After the AI answers

1. Copy the JSON into a file, e.g. `ghost-import.json`, and check it parses:

   ```sh
   python3 -m json.tool ghost-import.json > /dev/null && echo ok
   ```

2. Spot-check: every `source_id` / `target_id` exists, mirrored pairs share a note, `connections` arrays are empty.
3. In GHOST: **Settings → Import / Export → Import**, choose the file.
4. To move the same data into the portable bundle format afterwards:

   ```sh
   ghost.py ingest data/ghost-import.json --template exports/project-2.json -o imports/from-chat.json
   ```

