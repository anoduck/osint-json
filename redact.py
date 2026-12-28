#!/usr/bin/env python3
"""
redact.py - .gitignore-aware scanner for sensitive phrases.

Walks the repository, skips every path that the .gitignore rules exclude,
scans the remaining text files a***REMOVED***inst a word list (bad-words.txt by default),
reports every hit, and with --apply replaces each phrase with its alternative
(the same job `ambr` does for one file/phrase, done for the whole tree).

Word list format (UTF-8, one entry per line):
    phrase
    phrase => alternative text
    phrase<TAB>alternative text
    phrase -> alternative text
    phrase | alternative text

Blank lines and lines starting with '#' are ignored. An entry without an
alternative is replaced with --replacement (default "[REDACTED]").
Phrases match case-insensitively, across arbitrary whitespace, and only as
whole words (disable with --case-sensitive / --no-word-boundary).

Examples:
    python3 redact.py --words bad-words.txt                     # dry run
    python3 redact.py --words bad-words.txt --apply             # rewrite in place
    python3 redact.py --words bad-words.txt --report scrub.json
    python3 redact.py --words bad-words.txt --fail-on-match     # CI ***REMOVED***te
    python3 redact.py --words bad-words.txt --no-gitignore      # scan everything

Exit codes: 0 = clean (or hits without --fail-on-match), 1 = hits found with
--fail-on-match, 2 = usage error (missing word list, etc.).
"""

import argparse
import bisect
import fnmatch
import json
import os
import re
import sys

DEFAULT_REPLACEMENT = "[REDACTED]"
DEFAULT_WORDS = "bad-words.txt"
SKIP_DIRS = {".git"}
MAX_BYTES = 50 * 1024 * 1024  # larger files are skipped with a warning


# ---------------------------------------------------------------------------
# word list
# ---------------------------------------------------------------------------

def _clean(s):
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        s = s[1:-1]
    return s.strip()


def split_term(line):
    """Return (phrase, alternative-or-None) for one word-list line."""
    for sep in ("\t", " => ", " -> ", " | ", "=>", "->"):
        if sep in line:
            a, b = line.split(sep, 1)
            return _clean(a), _clean(b) or None
    return _clean(line), None


def load_terms(path, default_replacement):
    terms = []
    seen = set()
    with open(path, encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.rstrip("\r\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            phrase, alt = split_term(line)
            if not phrase:
                continue
            key = " ".join(phrase.split())
            if key.casefold() in seen:
                continue
            seen.add(key.casefold())
            terms.append((key, alt or default_replacement))
    return terms


def mask(phrase):
    """Mask a phrase for display: first and last letter of each word kept."""
    out = []
    for w in phrase.split():
        if len(w) <= 1:
            out.append(w)
        elif len(w) == 2:
            out.append(w[0] + "*")
        else:
            out.append(w[0] + "*" * (len(w) - 2) + w[-1])
    return " ".join(out)


# ---------------------------------------------------------------------------
# .gitignore handling (nested .gitignore files, ne***REMOVED***tion, dir-only, **)
# ---------------------------------------------------------------------------

def _translate(pat):
    """gitignore glob -> regex body (no anchors)."""
    out = []
    i, n = 0, len(pat)
    while i < n:
        c = pat[i]
        if c == "*":
            if pat.startswith("**", i):
                out.append(".*")
                i += 2
                if i < n and pat[i] == "/":
                    i += 1
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            j = i + 1
            if j < n and pat[j] in "!^":
                j += 1
            if j < n and pat[j] == "]":
                j += 1
            while j < n and pat[j] != "]":
                j += 1
            if j >= n:
                out.append(re.escape(c))
            else:
                stuff = pat[i + 1:j]
                if stuff and stuff[0] in "!^":
                    stuff = "^" + stuff[1:]
                out.append("[" + stuff + "]")
                i = j
        else:
            out.append(re.escape(c))
        i += 1
    return "".join(out)


def _pattern_hits(sub, pat, is_dir):
    dir_only = pat.endswith("/")
    p = pat.rstrip("/")
    if not p:
        return False
    if dir_only and not is_dir:
        return False
    anchored = p.startswith("/")
    if anchored:
        p = p[1:]
    rx = _translate(p)
    if anchored or "/" in p:
        return re.fullmatch(rx, sub) is not None
    return re.fullmatch(rx, sub.rsplit("/", 1)[-1]) is not None


def load_ignore_rules(root):
    """Return [(base_dir, pattern, ne***REMOVED***ted)] from every .gitignore in the tree."""
    rules = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        if ".gitignore" not in filenames:
            continue
        base = os.path.relpath(dirpath, root).replace(os.sep, "/")
        if base == ".":
            base = ""
        try:
            with open(os.path.join(dirpath, ".gitignore"), encoding="utf-8",
                      errors="replace") as f:
                lines = f.read().splitlines()
        except OSError:
            continue
        for raw in lines:
            line = raw.rstrip()
            if not line or line.lstrip().startswith("#"):
                continue
            neg = line.startswith("!")
            if neg:
                line = line[1:]
            if line:
                rules.append((base, line, neg))
    return rules


def is_ignored(relpath, rules, is_dir):
    ignored = False
    for base, pat, neg in rules:
        if base:
            prefix = base + "/"
            if not relpath.startswith(prefix):
                continue
            sub = relpath[len(prefix):]
        else:
            sub = relpath
        if _pattern_hits(sub, pat, is_dir):
            if neg and is_dir:
                continue
            ignored = not neg
    return ignored


def _excluded(rel, globs):
    for g in globs:
        if fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(os.path.basename(rel), g):
            return True
    return False


def iter_files(root, rules, use_gitignore=True, extra_excludes=()):
    root = os.path.abspath(root)
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        if rel_dir == ".":
            rel_dir = ""
        keep = []
        for d in sorted(dirnames):
            if d in SKIP_DIRS:
                continue
            rel = f"{rel_dir}/{d}" if rel_dir else d
            if _excluded(rel, extra_excludes):
                continue
            if use_gitignore and is_ignored(rel, rules, True):
                continue
            keep.append(d)
        dirnames[:] = keep
        for fn in sorted(filenames):
            rel = f"{rel_dir}/{fn}" if rel_dir else fn
            if _excluded(rel, extra_excludes):
                continue
            if use_gitignore and is_ignored(rel, rules, False):
                continue
            yield rel


# ---------------------------------------------------------------------------
# matching
# ---------------------------------------------------------------------------

def build_matcher(terms, case_sensitive, word_boundary):
    """One alternation over all terms, longest first so the longest wins."""
    info = sorted(terms, key=lambda t: len(t[0]), reverse=True)
    parts = []
    for i, (phrase, _alt) in enumerate(info):
        rx = r"\s+".join(re.escape(w) for w in phrase.split())
        if word_boundary:
            if phrase[:1].isalnum() or phrase[:1] == "_":
                rx = r"(?<![\w])" + rx
            if phrase[-1:].isalnum() or phrase[-1:] == "_":
                rx = rx + r"(?![\w])"
        parts.append("(?P<t%d>%s)" % (i, rx))
    flags = 0 if case_sensitive else re.IGNORECASE
    return re.compile("|".join(parts), flags), info


def find_hits(text, rx):
    """Return [(match, term_index, line_no)] for every match in text."""
    nl = [i for i, ch in enumerate(text) if ch == "\n"]
    hits = []
    for m in rx.finditer(text):
        idx = int(m.lastgroup[1:])
        line = bisect.bisect_left(nl, m.start()) + 1
        hits.append((m, idx, line))
    return hits


def replace_all(text, rx, info):
    """Single-pass replacement; returns (new_text, {term_index: count})."""
    counts = {}

    def repl(m):
        idx = int(m.lastgroup[1:])
        counts[idx] = counts.get(idx, 0) + 1
        return info[idx][1]

    return rx.sub(repl, text), counts


def read_text(path):
    """Return decoded text, or None for binary / oversized / unreadable files."""
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_BYTES + 1)
    except OSError:
        return None
    if len(data) > MAX_BYTES:
        return None
    if b"\0" in data[:8192]:
        return None
    try:
        return data.decode("utf-8", "surro***REMOVED***teescape")
    except Exception:
        return None


def write_text(path, text):
    with open(path, "w", encoding="utf-8", errors="surro***REMOVED***teescape", newline="") as f:
        f.write(text)


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(
        description="Scan files not ignored by .gitignore for sensitive phrases.")
    ap.add_argument("--root", default=".", help="repository root (default: .)")
    ap.add_argument("-w", "--words", default=None,
                    help=f"word list file (default: {DEFAULT_WORDS} in the root)")
    ap.add_argument("-r", "--replacement", default=DEFAULT_REPLACEMENT,
                    help=f"replacement for entries without an alternative (default: {DEFAULT_REPLACEMENT!r})")
    ap.add_argument("--apply", action="store_true",
                    help="rewrite files with the replacements (default: report only)")
    ap.add_argument("--report", metavar="FILE",
                    help="write a JSON report to FILE")
    ap.add_argument("--show-phrases", action="store_true",
                    help="print the matched phrases unmasked (default: masked)")
    ap.add_argument("--case-sensitive", action="store_true")
    ap.add_argument("--no-word-boundary", action="store_true",
                    help="match phrases as substrings, not whole words")
    ap.add_argument("--no-gitignore", action="store_true",
                    help="ignore the .gitignore rules and scan everything")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                    help="additional glob to exclude (repeatable)")
    ap.add_argument("--fail-on-match", action="store_true",
                    help="exit 1 if any phrase is found")
    args = ap.parse_args()

    root = os.path.abspath(args.root)
    words_path = args.words or os.path.join(root, DEFAULT_WORDS)
    if not os.path.isfile(words_path):
        sys.exit(f"word list not found: {words_path} (pass --words PATH)")

    try:
        terms = load_terms(words_path, args.replacement)
    except OSError as e:
        sys.exit(f"cannot read word list {words_path}: {e}")
    if not terms:
        sys.exit(f"word list is empty: {words_path}")

    rx, info = build_matcher(terms, args.case_sensitive, not args.no_word_boundary)

    rules = load_ignore_rules(root) if not args.no_gitignore else []

    # never scan the word list, this script, or the report being written
    skip = {os.path.abspath(words_path)}
    try:
        skip.add(os.path.abspath(__file__))
    except NameError:
        pass
    if args.report:
        skip.add(os.path.abspath(args.report))

    scanned = skipped_binary = skipped_ignored = 0
    files_with_hits = 0
    total_matches = 0
    report_files = {}

    for rel in iter_files(root, rules, use_gitignore=not args.no_gitignore,
                          extra_excludes=args.exclude):
        path = os.path.join(root, rel)
        if os.path.abspath(path) in skip:
            continue
        text = read_text(path)
        if text is None:
            skipped_binary += 1
            continue
        scanned += 1
        hits = find_hits(text, rx)
        if not hits:
            continue
        files_with_hits += 1
        total_matches += len(hits)

        per_term = {}
        for m, idx, line in hits:
            per_term.setdefault(idx, []).append(line)
        report_files[rel] = [
            {
                "term": idx,
                "masked": mask(info[idx][0]),
                "phrase": info[idx][0] if args.show_phrases else None,
                "count": len(lines),
                "lines": lines,
                "replacement": info[idx][1],
            }
            for idx, lines in sorted(per_term.items())
        ]

        print(f"{rel}")
        for entry in report_files[rel]:
            shown = entry["phrase"] if args.show_phrases else entry["masked"]
            print(f"  {entry['count']}x {shown!r} -> {entry['replacement']!r}  "
                  f"line(s) {', '.join(str(x) for x in entry['lines'][:10])}"
                  + (" ..." if len(entry["lines"]) > 10 else ""))

        if args.apply:
            new_text, _counts = replace_all(text, rx, info)
            if new_text != text:
                write_text(path, new_text)

    print()
    print(f"words: {len(terms)} phrases from {os.path.relpath(words_path, root)}")
    print(f"files: {scanned} scanned, {files_with_hits} with hits, "
          f"{skipped_binary} binary/oversized skipped, "
          f"{len(rules) if rules else 0} .gitignore rule(s) applied")
    print(f"matches: {total_matches}"
          + (" (replaced)" if args.apply and total_matches else " (dry run; use --apply to replace)"))

    if args.report:
        report = {
            "tool": "redact.py",
            "root": root,
            "words_file": os.path.relpath(words_path, root),
            "applied": bool(args.apply),
            "terms": len(terms),
            "files_scanned": scanned,
            "files_with_hits": files_with_hits,
            "files_binary_skipped": skipped_binary,
            "total_matches": total_matches,
            "files": report_files,
        }
        with open(args.report, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
            f.write("\n")
        print(f"report: {args.report}")

    if args.fail_on_match and total_matches:
        sys.exit(1)


if __name__ == "__main__":
    main()
