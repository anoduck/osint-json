# vim: set ft=just:
# -*- mode: just -*-
# ------------------------------
# Settings
# ------------------------------
set shell := ["bash", "-euo", "pipefail", "-c"]
set dotenv-load := true

# -------------------------
# Variables
# -------------------------
export PATH := env("PATH")

GHOST := "python3 ghost.py"

DATE := `date +%F`

EXPORTS := "exports"
IMPORTS := "imports"

REMOTE_GHOST := env("REMOTE_GHOST")
REMOTE_USER := env("REMOTE_USER")


GHOST_TOKEN := env("GHOST_TOKEN")
GHOST_URL := env("GHOST_URL")
OLD_PROJ := env("OLD_PROJ")

OLD_PROJ_NAME := env("OLD_PROJECT_NAME", "")
NEW_PROJ_NAME := env("NEW_PROJECT", "***REMOVED*** v2")
RECOVERY := "ghost-recovery.json"
ENV_FILE := ".env"

EXPORT_FILE := EXPORTS + "/project-" + OLD_PROJ + "-" + DATE + ".json"
REBUILT := IMPORTS + "/rebuilt.json"

CHAT_DATA := "data/ghost-import.json"

# -------------------------
# Defaults
# -------------------------
# List available recipes (this is the default when you just run `just`)
[group('meta')]
default:
    @just --list --unsorted

# Show help / list recipes with descriptions
[group('meta')]
help:
    @just --list --unsorted

# -------------------------
# Guards
# -------------------------

_guard:
    @test -n "${GHOST_TOKEN:-}" || { echo "GHOST_TOKEN is not set in .env or the environment" >&2; exit 1; }

_tunnel_guard:
    @test -n "{{REMOTE_GHOST}}" || { echo "REMOTE_GHOST is not set in .env" >&2; exit 1; }

# -------------------------
# Commands
# -------------------------

# write NEW_PROJ=<id> into .env (replace the line if present, else append)
_store-new-proj ID:
    @if grep -q '^NEW_PROJ=' {{ENV_FILE}}; then \
        { grep -v '^NEW_PROJ=' {{ENV_FILE}} || true; printf 'NEW_PROJ=%s\n' '{{ID}}'; } > {{ENV_FILE}}.tmp; \
        mv {{ENV_FILE}}.tmp {{ENV_FILE}}; \
    else \
        printf 'NEW_PROJ=%s\n' '{{ID}}' >> {{ENV_FILE}}; \
    fi

# Establishes SSH tunnel with the remote host.
[group('tunnel')]
tunnel: _tunnel_guard
	ssh -f -N -T -o ExitOnForwardFailure=yes -o ControlMaster=auto -o ControlPath="/tmp/ghost-%r@%h:%p" \
	-o ServerAliveInterval=30 \
	-o ServerAliveCountMax=3 \
	-L 3001:localhost:3001 {{REMOTE_USER}}@{{REMOTE_GHOST}}
	@echo "tunnel open on 127.0.0.1:3001"

[group('tunnel')]
tunnel-close:
    @ssh -O exit -o ControlPath=/tmp/ghost-%r@%h:%p {{REMOTE_GHOST}} 2>/dev/null || true

# ------------------------------------------------------

# step 1 — pull the current state of the old project and check it
[group('check')]
fetch: _guard
    {{GHOST}} fetch --project {{OLD_PROJ}} -o {{EXPORT_FILE}}

# run the duplicate / dangling / case checks on any export file
[group('check')]
check:
    {{GHOST}} check {{EXPORT_FILE}}

# step 2 — apply the recovery list -> complete clean dataset
# (depends on fetch, so the export is always current)
[group('check')]
clean: fetch
    {{GHOST}} clean {{EXPORT_FILE}} --recovery {{RECOVERY}} -o {{REBUILT}}
    {{GHOST}} check {{REBUILT}}

# -------------------------------------------------------

# step 3 — create the new empty project, store its id as NEW_PROJ in .env
[group('Project Management')]
new-project name="{{NEW_PROJECT}}": _guard
    #!/usr/bin/env bash
    set -euo pipefail
    json=$({{GHOST}} new-project --name "{{name}}")
    id=$(printf '%s\n' "$json" | jq -r '.project.id // .id // empty')
    if [ -z "$id" ]; then
        echo "could not read the new project id from the response:" >&2
        printf '%s\n' "$json" >&2
        exit 1
    fi
    just _store-new-proj "$id"
    echo "new project id: $id  (NEW_PROJ written to {{ENV_FILE}})"

# ---------------------------------------------------------------------------
# step 4 — push the rebuilt file into the new project, then verify live
[group('Project Management')]
push: _guard
    #!/usr/bin/env bash
    set -euo pipefail
    project=$(grep -E '^NEW_PROJ=' {{ENV_FILE}} | tail -n1 | cut -d= -f2- || true)
    project=${project:-${NEW_PROJ:-}}
    if [ -z "$project" ]; then
        echo "NEW_PROJ is not set in {{ENV_FILE}}; run 'just new-project' first" >&2
        exit 1
    fi
    {{GHOST}} push {{REBUILT}} --project "$project" --strict
    {{GHOST}} check --api --project "$project"

# ---------------------------------------------------------------------------
# step 5 — drop the old project (only after step 4 looks right)
[group('Project Management')]
drop CONFIRM="{{OLD_PROJ_NAME}}": _guard
    @if [ -z "{{CONFIRM}}" ]; then \
        echo 'set OLD_PROJ_NAME in .env or pass CONFIRM="<project name>"' >&2; exit 1; fi
    {{GHOST}} drop-project {{OLD_PROJ}} --confirm "{{CONFIRM}}" --execute

# ---------------------------------------------------------------------------
# the whole sequence: fetch -> clean -> new-project -> push/verify
[group('Project Management')]
rebuild: clean new-project push

# ---------------------------------------------------------------------------

# Import output generated from AI Chat into Ghost
[group('Import')]
ingest:
	{{GHOST}} ingest {{CHAT_DATA}} --template {{EXPORT_FILE}} -o {{IMPORTS}}/import.json

# ---------------------------------------------------------------------------

# Both recipes below failed to run due to absence of providing confirmation.

# alternative to rebuilding: repair the old project in place (dry run first)
# prune-dry:
    # {{GHOST}} prune --recovery {{RECOVERY}} --project {{OLD_PROJ}}

# prune: _guard
    # {{GHOST}} prune --recovery {{RECOVERY}} --project {{OLD_PROJ}} --execute

# ---------------------------------------------------------------------------
# Curl an API mapping from Ghost
[group('dev')]
grep_api:
	curl -H "Authorization: Bearer {{GHOST_TOKEN}}" http://{{GHOST_URL}}/api/openapi.json -o openapi-$(date +%F).json
