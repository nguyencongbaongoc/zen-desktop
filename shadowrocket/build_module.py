#!/usr/bin/env python3
"""Compile zen-desktop default filter lists and exclusions into Shadowrocket iOS artifacts."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import ipaddress
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

DEFAULT_REPO_RAW_BASE = (
    "https://raw.githubusercontent.com/YOUR_GITHUB_USER/zen-desktop/master/shadowrocket"
)
DEFAULT_MAX_RULES = 65000
DEFAULT_CACHE_TTL_HOURS = 24
MAX_INCLUDE_DEPTH = 10
USER_AGENT = "Zen-Shadowrocket-Compiler/1.0"

# Hard-protected suffixes: never block the domain or any of its subdomains.
HARD_PROTECTED_SUFFIXES: tuple[str, ...] = (
    "apple.com",
    "icloud.com",
    "mzstatic.com",
    "push.apple.com",
    "captive.apple.com",
    "ocsp.apple.com",
    "github.com",
    "githubusercontent.com",
    "cdn-apple.com",
    "apple-cloudkit.com",
    "icloud-content.com",
    "apple-livephotoskit.com",
    "icloud.com.cn",
)

# Apex-only protected domains: never block the root domain itself, while still
# allowing explicit ad/tracking subdomains (e.g. adservice.google.com).
APEX_PROTECTED_DOMAINS: frozenset[str] = frozenset(
    {
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "youtube.com",
        "ytimg.com",
        "googlevideo.com",
        "facebook.com",
        "fbcdn.net",
        "instagram.com",
        "jsdelivr.net",
        "amazonaws.com",
        "akamaihd.net",
        "fastly.net",
        "microsoft.com",
        "windows.com",
    }
)

# Never allow bare multi-level public suffixes to be added as DOMAIN-SUFFIX rules.
BARE_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk",
        "org.uk",
        "gov.uk",
        "ac.uk",
        "com.vn",
        "net.vn",
        "org.vn",
        "com.au",
        "net.au",
        "com.br",
        "com.cn",
        "co.jp",
        "co.kr",
        "com.tw",
        "com.hk",
        "com.sg",
    }
)

HOSTS_IGNORE_NAMES: frozenset[str] = frozenset(
    {
        "0.0.0.0",
        "127.0.0.1",
        "::1",
        "broadcasthost",
        "local",
        "localdomain",
        "localhost",
        "localhost.localdomain",
    }
)

# Modifiers safe to collapse into pure-domain allow/block rules.
ALLOWED_PURE_DOMAIN_MODIFIERS: frozenset[str] = frozenset({"all", "important"})

COSMETIC_MARKERS: tuple[str, ...] = ("##", "#@#", "#?#", "#$#", "#%#", "$$", "$@$")

RE_HOSTS_LINE = re.compile(r"^(?:0\.0\.0\.0|127\.0\.0\.1)\s+(.+)$")
RE_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
RE_TLD = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
RE_PURE_DOMAIN_PATTERN = re.compile(r"^\|\|([^\s/*?$|@]+)\^$")
RE_PURE_DOMAIN_WHITELIST_PATTERN = re.compile(r"^\|\|([^\s/*?$|@]+)\^$")

COSMETIC_NEWS_DOMAINS: tuple[str, ...] = (
    "vnexpress.net",
    "dantri.com.vn",
    "tuoitre.vn",
    "thanhnien.vn",
    "kenh14.vn",
    "forbes.com",
    "theguardian.com",
    "cnn.com",
    "nytimes.com",
    "bbc.com",
    "bbc.co.uk",
)


@dataclass(frozen=True)
class ParsedRuleEntry:
    """Single parsed network rule before deduplication and pruning."""

    kind: str  # "DOMAIN-SUFFIX", "IP-CIDR", "IP-CIDR6"
    value: str  # canonical domain or CIDR string
    priority: int


@dataclass
class BuildStats:
    """Summary metrics reported by a build run."""

    lists_loaded: int
    total_lines_read: int
    badfilters_collected: int
    badfilter_hits: int
    whitelist_raw: int
    whitelist_final: int
    block_raw: int
    block_protected_dropped: int
    block_whitelist_shadowed: int
    block_pruned_subdomains: int
    block_capped_dropped: int
    block_final: int
    whitelist_file_lines: int
    block_file_lines: int


def ensure_gitignore_entries(repo_root: Path) -> bool:
    """Ensure shadowrocket/.cache/ is ignored in the repository .gitignore."""
    gitignore_path = repo_root / ".gitignore"
    existing_lines: list[str] = []
    if gitignore_path.exists():
        existing_lines = gitignore_path.read_text(encoding="utf-8").splitlines()

    needed = ["shadowrocket/.cache/"]
    existing_set = {line.strip() for line in existing_lines}
    to_add = [entry for entry in needed if entry not in existing_set]
    if not to_add:
        return False

    new_lines = list(existing_lines) + to_add
    content = "\n".join(new_lines) + "\n"
    gitignore_path.write_text(content, encoding="utf-8", newline="\n")
    return True


def is_valid_rfc1123_domain(domain: str) -> bool:
    """Validate strict RFC-1123 hostname suitable for Shadowrocket DOMAIN-SUFFIX."""
    if not domain or len(domain) > 253:
        return False
    if domain in BARE_PUBLIC_SUFFIXES:
        return False
    labels = domain.split(".")
    if len(labels) < 2:
        return False
    for label in labels:
        if not RE_LABEL.match(label):
            return False
    return bool(RE_TLD.match(labels[-1]))


def classify_target(raw_target: str) -> tuple[str, str] | None:
    """Classify a stripped host/IP target into (kind, canonical_value) or None."""
    target = raw_target.strip().lower().rstrip(".")
    if not target:
        return None

    # Strip IPv6 brackets if present, e.g. [2001:4860:4860::8888]
    ip_candidate = target[1:-1] if target.startswith("[") and target.endswith("]") else target
    try:
        ip_obj = ipaddress.ip_address(ip_candidate)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if not ip_obj.is_global:
            return None
        if ip_obj.version == 4:
            return ("IP-CIDR", f"{ip_obj.compressed}/32")
        return ("IP-CIDR6", f"{ip_obj.compressed}/128")

    # Reject ports, colons, underscores, or malformed labels.
    if ":" in target or "_" in target:
        return None
    if not is_valid_rfc1123_domain(target):
        return None
    return ("DOMAIN-SUFFIX", target)


def is_domain_or_subdomain(domain: str, suffixes: tuple[str, ...] | set[str] | frozenset[str]) -> bool:
    """Return True if domain equals or is a subdomain of any suffix in suffixes."""
    parts = domain.split(".")
    for i in range(len(parts)):
        candidate = ".".join(parts[i:])
        if candidate in suffixes:
            return True
    return False


def is_cosmetic_or_comment(line: str) -> bool:
    """Return True for comments, metadata headers, or cosmetic/scriptlet rules."""
    if not line:
        return True
    if line.startswith("!") or line.startswith("["):
        return True
    if line.startswith("#") and not line.startswith(("#@#", "##", "#?#", "#$#", "#%#")):
        return True
    for marker in COSMETIC_MARKERS:
        if marker in line:
            return True
    return False


def _regexp_pattern_end(s: str) -> int:
    """Return closing slash index for /regex/ patterns, matching zen-desktop."""
    escaped = False
    for i in range(1, len(s)):
        ch = s[i]
        if ch == "\\":
            escaped = not escaped
        elif ch == "/":
            if escaped:
                escaped = False
                continue
            if i + 1 == len(s) or s[i + 1] == "$":
                return i
        else:
            escaped = False
    return -1


def split_rule_parts(raw_rule: str) -> tuple[bool, str, str, bool]:
    """Split a network rule into (is_exception, pattern, raw_modifiers, has_modifiers)."""
    is_exception = False
    body = raw_rule
    if body.startswith("@@"):
        is_exception = True
        body = body[2:]

    if body.startswith("/"):
        end = _regexp_pattern_end(body)
        if end != -1:
            tail = body[end + 1 :]
            if tail.startswith("$"):
                return (is_exception, body[: end + 1], tail[1:], True)
            return (is_exception, body[: end + 1], "", False)

    if "$" in body:
        pattern, raw_modifiers = body.split("$", 1)
        return (is_exception, pattern, raw_modifiers, True)
    return (is_exception, body, "", False)


def parse_modifiers(raw_modifiers: str) -> frozenset[str]:
    """Parse comma-separated AdBlock modifiers into normalized lowercase tokens."""
    if not raw_modifiers:
        return frozenset()
    tokens = []
    for part in raw_modifiers.split(","):
        tok = part.strip().lower()
        if tok:
            tokens.append(tok)
    return frozenset(tokens)


def is_hosts_ignored_name(host: str) -> bool:
    """Match zen-desktop reHostsIgnore filter for special hosts entries."""
    h = host.lower().rstrip(".")
    if h in HOSTS_IGNORE_NAMES:
        return True
    if h.startswith("ip6-") and h[4:].replace("_", "").isalnum():
        return True
    return False


def parse_hosts_line(line: str) -> list[str]:
    """Extract target hostnames/IPs from a hosts-file line, or empty list if not hosts."""
    m = RE_HOSTS_LINE.match(line)
    if not m:
        return []
    fields_part = m.group(1).split("#", 1)[0]
    hosts = []
    for token in fields_part.split():
        cleaned = token.strip().lower().rstrip(".")
        if not cleaned or is_hosts_ignored_name(cleaned):
            continue
        hosts.append(cleaned)
    return hosts


def _eval_directive_condition(expr: str) -> bool:
    """Evaluate zen-desktop !#if condition where only 'adguard' is declared true."""
    pos = 0
    n = len(expr)

    def skip_spaces() -> None:
        nonlocal pos
        while pos < n and expr[pos] in (" ", "\t"):
            pos += 1

    def consume(tok: str) -> bool:
        nonlocal pos
        skip_spaces()
        if expr.startswith(tok, pos):
            pos += len(tok)
            return True
        return False

    def parse_or() -> bool:
        val = parse_and()
        while consume("||"):
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        val = parse_unary()
        while consume("&&"):
            rhs = parse_unary()
            val = val and rhs
        return val

    def parse_unary(depth: int = 0) -> bool:
        nonlocal pos
        if depth > 32:
            raise ValueError("directive nested too deep")
        if consume("!"):
            return not parse_unary(depth + 1)
        if consume("("):
            val = parse_or()
            if not consume(")"):
                raise ValueError("missing )")
            return val
        skip_spaces()
        start = pos
        while pos < n and (expr[pos].isalnum() or expr[pos] == "_"):
            pos += 1
        if pos == start:
            raise ValueError("expected identifier")
        ident = expr[start:pos]
        return ident == "adguard"

    result = parse_or()
    skip_spaces()
    if pos < n:
        raise ValueError("unexpected trailing input")
    return result


def _is_directive(line: str, name: str) -> bool:
    if not line.startswith(name):
        return False
    rest = line[len(name) :]
    return rest == "" or not (rest[0].isalnum() or rest[0] == "_")


def expand_filter_stream(
    current_url: str,
    content: str,
    fetch_fn: Callable[[str], str],
    visited: set[str] | None = None,
    depth: int = 0,
) -> list[str]:
    """Process !#if/!#else/!#endif and !#include directives like zen-desktop."""
    if visited is None:
        visited = set()
    if depth > MAX_INCLUDE_DEPTH or current_url in visited:
        return []
    visited.add(current_url)

    applied_blocks = 0
    skipped_blocks = 0
    lines: list[str] = []
    base_parsed = urllib.parse.urlparse(current_url)

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if _is_directive(line, "!#if"):
            try:
                cond = _eval_directive_condition(line[len("!#if") :])
            except ValueError:
                cond = False
            if skipped_blocks > 0 or not cond:
                skipped_blocks += 1
            else:
                applied_blocks += 1
            continue
        if _is_directive(line, "!#else"):
            if skipped_blocks == 1:
                skipped_blocks = 0
                applied_blocks += 1
            elif skipped_blocks == 0 and applied_blocks > 0:
                applied_blocks -= 1
                skipped_blocks = 1
            continue
        if _is_directive(line, "!#endif"):
            if skipped_blocks > 0:
                skipped_blocks -= 1
            elif applied_blocks > 0:
                applied_blocks -= 1
            continue

        if skipped_blocks > 0:
            continue

        if line.startswith("!#include"):
            target = line[len("!#include") :].strip()
            if not target:
                continue
            target_parsed = urllib.parse.urlparse(target)
            if target_parsed.scheme and target_parsed.netloc:
                if target_parsed.netloc.lower() != base_parsed.netloc.lower():
                    continue
                include_url = target
            else:
                include_url = urllib.parse.urljoin(current_url, target)
            try:
                inc_content = fetch_fn(include_url)
            except Exception as exc:  # pragma: no cover - defensive on network include
                print(f"[warn] failed to fetch include {include_url}: {exc}", file=sys.stderr)
                continue
            lines.extend(
                expand_filter_stream(
                    include_url,
                    inc_content,
                    fetch_fn,
                    visited=visited,
                    depth=depth + 1,
                )
            )
            continue

        lines.append(line)

    return lines


def collect_badfilters(
    lines_by_list: list[tuple[int, list[str]]],
) -> tuple[set[tuple[bool, str, frozenset[str]]], set[tuple[bool, str]]]:
    """Pass 1: collect all $badfilter entries globally across all filter lists."""
    badfilter_keys: set[tuple[bool, str, frozenset[str]]] = set()
    badfilter_unconditional: set[tuple[bool, str]] = set()

    for _, lines in lines_by_list:
        for line in lines:
            if is_cosmetic_or_comment(line):
                continue
            if RE_HOSTS_LINE.match(line):
                continue
            is_exception, pattern, raw_modifiers, has_modifiers = split_rule_parts(line)
            if not has_modifiers:
                continue
            mods = parse_modifiers(raw_modifiers)
            if "badfilter" not in mods:
                continue
            remaining = frozenset(m for m in mods if m != "badfilter")
            norm_pattern = pattern.strip().lower()
            badfilter_keys.add((is_exception, norm_pattern, remaining))
            if not remaining:
                badfilter_unconditional.add((is_exception, norm_pattern))

    return badfilter_keys, badfilter_unconditional


def is_canceled_by_badfilter(
    is_exception: bool,
    pattern: str,
    mods: frozenset[str],
    badfilter_keys: set[tuple[bool, str, frozenset[str]]],
    badfilter_unconditional: set[tuple[bool, str]],
) -> bool:
    """Return True if a rule matches a collected $badfilter rule."""
    norm_pattern = pattern.strip().lower()
    if (is_exception, norm_pattern) in badfilter_unconditional:
        return True
    if (is_exception, norm_pattern, mods) in badfilter_keys:
        return True
    return False


def parse_whitelist_rule(line: str) -> tuple[str, str] | None:
    """Parse pure-domain exception rule @@||domain.tld^ (no path, no conditional mods)."""
    if not line.startswith("@@"):
        return None
    is_exception, pattern, raw_modifiers, has_modifiers = split_rule_parts(line)
    if not is_exception:
        return None
    if has_modifiers:
        mods = parse_modifiers(raw_modifiers)
        if not mods.issubset(ALLOWED_PURE_DOMAIN_MODIFIERS):
            return None
    m = RE_PURE_DOMAIN_WHITELIST_PATTERN.match(pattern.strip())
    if not m:
        return None
    return classify_target(m.group(1))


def parse_block_rule(
    line: str,
    badfilter_keys: set[tuple[bool, str, frozenset[str]]] | None = None,
    badfilter_unconditional: set[tuple[bool, str]] | None = None,
) -> list[tuple[str, str]]:
    """Parse safe pure-domain or hosts block rules; reject path/regex/conditional mods."""
    badfilter_keys = badfilter_keys or set()
    badfilter_unconditional = badfilter_unconditional or set()

    if is_cosmetic_or_comment(line) or line.startswith("@@"):
        return []

    hosts = parse_hosts_line(line)
    if hosts:
        results: list[tuple[str, str]] = []
        for host in hosts:
            synth_pattern = f"||{host}^"
            if is_canceled_by_badfilter(
                False, synth_pattern, frozenset({"all"}), badfilter_keys, badfilter_unconditional
            ):
                continue
            classified = classify_target(host)
            if classified is not None:
                results.append(classified)
        return results

    is_exception, pattern, raw_modifiers, has_modifiers = split_rule_parts(line)
    if is_exception:
        return []

    mods = parse_modifiers(raw_modifiers) if has_modifiers else frozenset()
    if "badfilter" in mods:
        return []
    if is_canceled_by_badfilter(
        False, pattern, mods, badfilter_keys, badfilter_unconditional
    ):
        return []

    if mods and not mods.issubset(ALLOWED_PURE_DOMAIN_MODIFIERS):
        return []

    m = RE_PURE_DOMAIN_PATTERN.match(pattern.strip())
    if not m:
        return []

    classified = classify_target(m.group(1))
    return [classified] if classified is not None else []


def prune_subdomain_set(domains: set[str]) -> tuple[set[str], int]:
    """Remove redundant subdomains when a parent domain is already present."""
    ordered = sorted(domains, key=lambda d: (d.count("."), d))
    kept: set[str] = set()
    pruned = 0
    for dom in ordered:
        parts = dom.split(".")
        covered = False
        for i in range(1, len(parts)):
            if ".".join(parts[i:]) in kept:
                covered = True
                break
        if covered:
            pruned += 1
        else:
            kept.add(dom)
    return kept, pruned


def prune_subdomain_priorities(domain_priorities: dict[str, int]) -> tuple[dict[str, int], int]:
    """Prune redundant subdomains while promoting parent priority if a child had higher priority."""
    # Process children first so any higher-priority (smaller number) child promotes its ancestor.
    by_depth_desc = sorted(domain_priorities.keys(), key=lambda d: (-d.count("."), d))
    promoted = dict(domain_priorities)
    for dom in by_depth_desc:
        parts = dom.split(".")
        child_prio = promoted[dom]
        for i in range(1, len(parts)):
            parent = ".".join(parts[i:])
            if parent in promoted and child_prio < promoted[parent]:
                promoted[parent] = child_prio

    kept_domains, pruned_count = prune_subdomain_set(set(promoted.keys()))
    return {dom: promoted[dom] for dom in kept_domains}, pruned_count


def compile_rules(
    lines_by_list: list[tuple[int, list[str]]],
    embedded_common: list[str],
    embedded_darwin: list[str],
    max_rules: int = DEFAULT_MAX_RULES,
) -> tuple[list[str], list[str], BuildStats]:
    """Run the two-pass AdBlock/Hosts -> Shadowrocket compilation pipeline."""
    badfilter_keys, badfilter_unconditional = collect_badfilters(lines_by_list)

    whitelist_domains: set[str] = set()
    whitelist_ips: set[tuple[str, str]] = set()
    protected_suffixes = set(HARD_PROTECTED_SUFFIXES)

    for raw_dom in list(embedded_common) + list(embedded_darwin) + list(HARD_PROTECTED_SUFFIXES):
        classified = classify_target(raw_dom)
        if classified is None:
            continue
        kind, value = classified
        if kind == "DOMAIN-SUFFIX":
            whitelist_domains.add(value)
            if raw_dom in embedded_common or raw_dom in HARD_PROTECTED_SUFFIXES:
                protected_suffixes.add(value)
        else:
            whitelist_ips.add((kind, value))

    block_domain_prio: dict[str, int] = {}
    block_ip_prio: dict[tuple[str, str], int] = {}
    total_lines_read = 0
    badfilter_hits = 0
    whitelist_raw_count = len(whitelist_domains) + len(whitelist_ips)
    block_raw_count = 0

    for priority, lines in lines_by_list:
        for line in lines:
            total_lines_read += 1
            if is_cosmetic_or_comment(line):
                continue

            if line.startswith("@@"):
                is_exc, pattern, raw_mods, has_mods = split_rule_parts(line)
                mods = parse_modifiers(raw_mods) if has_mods else frozenset()
                if "badfilter" in mods:
                    continue
                if is_canceled_by_badfilter(
                    is_exc, pattern, mods, badfilter_keys, badfilter_unconditional
                ):
                    badfilter_hits += 1
                    continue
                wl = parse_whitelist_rule(line)
                if wl is not None:
                    whitelist_raw_count += 1
                    kind, val = wl
                    if kind == "DOMAIN-SUFFIX":
                        whitelist_domains.add(val)
                    else:
                        whitelist_ips.add((kind, val))
                continue

            # Track badfilter cancellations on non-hosts network rules too
            if not RE_HOSTS_LINE.match(line):
                is_exc, pattern, raw_mods, has_mods = split_rule_parts(line)
                mods = parse_modifiers(raw_mods) if has_mods else frozenset()
                if "badfilter" not in mods and is_canceled_by_badfilter(
                    is_exc, pattern, mods, badfilter_keys, badfilter_unconditional
                ):
                    badfilter_hits += 1
                    continue

            parsed_blocks = parse_block_rule(line, badfilter_keys, badfilter_unconditional)
            for kind, val in parsed_blocks:
                block_raw_count += 1
                if kind == "DOMAIN-SUFFIX":
                    prev = block_domain_prio.get(val)
                    if prev is None or priority < prev:
                        block_domain_prio[val] = priority
                else:
                    key = (kind, val)
                    prev = block_ip_prio.get(key)
                    if prev is None or priority < prev:
                        block_ip_prio[key] = priority

    # Prune whitelist subdomains first
    pruned_wl_domains, _ = prune_subdomain_set(whitelist_domains)

    # Filter hard-protected suffixes, apex-only protected domains, and whitelist shadows
    safe_block_domains: dict[str, int] = {}
    protected_dropped = 0
    whitelist_shadowed = 0
    for dom, prio in block_domain_prio.items():
        if dom in APEX_PROTECTED_DOMAINS or is_domain_or_subdomain(dom, protected_suffixes):
            protected_dropped += 1
            continue
        if is_domain_or_subdomain(dom, pruned_wl_domains):
            whitelist_shadowed += 1
            continue
        safe_block_domains[dom] = prio

    safe_block_ips: dict[tuple[str, str], int] = {}
    for ip_key, prio in block_ip_prio.items():
        if ip_key in whitelist_ips:
            whitelist_shadowed += 1
            continue
        safe_block_ips[ip_key] = prio

    # Prune redundant subdomains from blocklist
    pruned_block_domains, pruned_subdomains = prune_subdomain_priorities(safe_block_domains)

    whitelist_entries = [f"DOMAIN-SUFFIX,{d}" for d in sorted(pruned_wl_domains)] + [
        f"{kind},{val},no-resolve" for kind, val in sorted(whitelist_ips)
    ]

    # Combine block entries for priority-aware budget capping
    all_block_candidates: list[ParsedRuleEntry] = [
        ParsedRuleEntry("DOMAIN-SUFFIX", dom, prio)
        for dom, prio in pruned_block_domains.items()
    ] + [
        ParsedRuleEntry(kind, val, prio)
        for (kind, val), prio in safe_block_ips.items()
    ]

    # Reserve enough headroom so combined .list file lines remain strictly < max_rules (65000)
    header_reserve = 20
    block_budget = max(0, max_rules - len(whitelist_entries) - header_reserve)
    capped_dropped = 0
    if len(all_block_candidates) > block_budget:
        all_block_candidates.sort(key=lambda e: (e.priority, 0 if e.kind == "DOMAIN-SUFFIX" else 1, e.value))
        capped_dropped = len(all_block_candidates) - block_budget
        all_block_candidates = all_block_candidates[:block_budget]

    # Deterministic final output ordering
    all_block_candidates.sort(key=lambda e: (0 if e.kind == "DOMAIN-SUFFIX" else 1, e.kind, e.value))
    block_entries = [
        f"DOMAIN-SUFFIX,{e.value}" if e.kind == "DOMAIN-SUFFIX" else f"{e.kind},{e.value},no-resolve"
        for e in all_block_candidates
    ]

    stats = BuildStats(
        lists_loaded=len(lines_by_list),
        total_lines_read=total_lines_read,
        badfilters_collected=len(badfilter_keys),
        badfilter_hits=badfilter_hits,
        whitelist_raw=whitelist_raw_count,
        whitelist_final=len(whitelist_entries),
        block_raw=block_raw_count,
        block_protected_dropped=protected_dropped,
        block_whitelist_shadowed=whitelist_shadowed,
        block_pruned_subdomains=pruned_subdomains,
        block_capped_dropped=capped_dropped,
        block_final=len(block_entries),
        whitelist_file_lines=0,
        block_file_lines=0,
    )
    return whitelist_entries, block_entries, stats


def _cache_file_for_url(cache_dir: Path, url: str) -> Path:
    digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
    parsed = urllib.parse.urlparse(url)
    raw_name = Path(parsed.path).name or "list.txt"
    safe_slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", raw_name)[:48]
    return cache_dir / f"{digest}_{safe_slug}"


def fetch_url_cached(
    url: str,
    cache_dir: Path,
    ttl_hours: float = DEFAULT_CACHE_TTL_HOURS,
    refresh: bool = False,
    offline: bool = False,
) -> str:
    """Download a filter list URL with caching and retries."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_path = _cache_file_for_url(cache_dir, url)

    if cache_path.exists() and not refresh:
        age_seconds = time.time() - cache_path.stat().st_mtime
        if offline or age_seconds <= ttl_hours * 3600:
            return cache_path.read_text(encoding="utf-8", errors="replace")

    if offline:
        raise FileNotFoundError(f"Offline mode enabled and cache missing for {url}")

    last_err: Exception | None = None
    parsed_url = urllib.parse.urlsplit(url)
    safe_path = urllib.parse.quote(urllib.parse.unquote(parsed_url.path), safe="/:@-._~!$&'()*+,;=")
    safe_query = urllib.parse.quote(urllib.parse.unquote(parsed_url.query), safe="=&:@-._~!$'()*+,;/?")
    encoded_url = urllib.parse.urlunsplit(
        (parsed_url.scheme, parsed_url.netloc, safe_path, safe_query, parsed_url.fragment)
    )
    for attempt in range(3):
        req = urllib.request.Request(encoded_url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw_bytes = resp.read()
            text = raw_bytes.decode("utf-8", errors="replace")
            cache_path.write_text(text, encoding="utf-8", newline="\n")
            return text
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_err = exc
            if attempt < 2:
                time.sleep(1.5 * (2**attempt))

    if cache_path.exists():
        print(f"[warn] using stale cache for {url}: {last_err}", file=sys.stderr)
        return cache_path.read_text(encoding="utf-8", errors="replace")

    raise RuntimeError(f"Failed to download {url}: {last_err}")


def render_cosmetic_js() -> str:
    """Return safe, lightweight cosmetic-hiding JavaScript for Shadowrocket http-response."""
    return """// Zen Cosmetic Hiding for Shadowrocket (Optional Safari Helper)
// Runs only on targeted news pages configured in zen-cosmetic-optional.sgmodule.
(function () {
  "use strict";
  try {
    if (typeof $response === "undefined" || !$response || !$response.body) {
      $done({});
      return;
    }

    var headers = $response.headers || {};
    var contentType = "";
    for (var key in headers) {
      if (Object.prototype.hasOwnProperty.call(headers, key) && key.toLowerCase() === "content-type") {
        contentType = String(headers[key]).toLowerCase();
        break;
      }
    }
    if (contentType && contentType.indexOf("text/html") === -1) {
      $done({});
      return;
    }

    var body = String($response.body);
    if (body.indexOf("zen-cosmetic-style") !== -1) {
      $done({});
      return;
    }

    var css = [
      "ins.adsbygoogle,",
      "[id^='div-gpt-ad'],",
      "[id^='google_ads_iframe'],",
      "[data-ad-slot],",
      "[data-ad-client],",
      ".adsbygoogle,",
      ".ad-banner,",
      ".ads-banner,",
      ".banner-ads,",
      ".banner_ads,",
      ".box-quang-cao,",
      ".quang-cao,",
      "[class*='ads-container'],",
      "[id*='ads-container'],",
      ".ad-slot,",
      ".dfp-ad,",
      ".sponsored-banner",
      "{display:none!important;visibility:hidden!important;height:0!important;min-height:0!important;margin:0!important;padding:0!important;overflow:hidden!important;}"
    ].join("");

    var styleTag = "<style id=\\"zen-cosmetic-style\\">" + css + "</style>";
    var patched = body;
    if (/<\\/head>/i.test(body)) {
      patched = body.replace(/<\\/head>/i, styleTag + "</head>");
    } else if (/<\\/body>/i.test(body)) {
      patched = body.replace(/<\\/body>/i, styleTag + "</body>");
    } else {
      patched = styleTag + body;
    }

    $done({ body: patched });
  } catch (err) {
    $done({});
  }
})();
"""


def render_privacy_sgmodule(repo_raw_base: str, stats: BuildStats) -> str:
    """Render main lightweight zen-privacy.sgmodule (NO MITM, NO SSL pinning impact)."""
    base = repo_raw_base.rstrip("/")
    return (
        "#!name=Zen Privacy\n"
        f"#!desc=iOS rule-set compiled from irbis-sh/zen-desktop ({stats.whitelist_final} whitelist, {stats.block_final} block rules; no MITM).\n"
        "#!system=ios\n"
        "\n"
        "[Rule]\n"
        f"RULE-SET,{base}/zen-whitelist.list,DIRECT\n"
        f"RULE-SET,{base}/zen-block.list,REJECT\n"
    )


def render_cosmetic_sgmodule(repo_raw_base: str) -> str:
    """Render optional Safari cosmetic module with strict explicit MITM hostnames (no '*')."""
    base = repo_raw_base.rstrip("/")
    explicit_hosts: list[str] = []
    for dom in COSMETIC_NEWS_DOMAINS:
        explicit_hosts.append(dom)
        explicit_hosts.append(f"www.{dom}")

    hosts_csv = ", ".join(explicit_hosts)
    escaped_domains = "|".join(re.escape(d) for d in COSMETIC_NEWS_DOMAINS)
    script_pattern = rf"^https?:\/\/(?:www\.)?(?:{escaped_domains})(?:\/|$)"

    header_rewrite_lines = []
    for dom in COSMETIC_NEWS_DOMAINS:
        dom_re = re.escape(dom)
        header_rewrite_lines.append(
            f"^https?:\\/\\/(?:www\\.)?{dom_re}(?:\\/|$) header-del Content-Security-Policy"
        )
        header_rewrite_lines.append(
            f"^https?:\\/\\/(?:www\\.)?{dom_re}(?:\\/|$) header-del Content-Security-Policy-Report-Only"
        )

    return (
        "#!name=Zen Cosmetic (Optional)\n"
        "#!desc=Optional Safari cosmetic ad-hiding on selected news sites only (targeted MITM, no global wildcard).\n"
        "#!system=ios\n"
        "\n"
        "[Header Rewrite]\n"
        + "\n".join(header_rewrite_lines)
        + "\n\n"
        "[Script]\n"
        f"zen-cosmetic = type=http-response,pattern={script_pattern},requires-body=1,max-size=524288,timeout=10,script-path={base}/cosmetic.js\n"
        "\n"
        "[MITM]\n"
        f"hostname = %APPEND% {hosts_csv}\n"
    )


def build_all(
    sources_path: Path,
    output_dir: Path,
    repo_raw_base: str,
    max_rules: int = DEFAULT_MAX_RULES,
    cache_ttl_hours: float = DEFAULT_CACHE_TTL_HOURS,
    refresh: bool = False,
    offline: bool = False,
) -> BuildStats:
    """Load sources.json, download & compile rules, and write Shadowrocket artifacts."""
    repo_root = sources_path.resolve().parent.parent
    if (repo_root / "go.mod").exists():
        ensure_gitignore_entries(repo_root)

    sources_data = json.loads(sources_path.read_text(encoding="utf-8"))
    filter_lists = [item for item in sources_data.get("filter_lists", []) if item.get("enabled")]
    embedded = sources_data.get("embedded_exclusions", {})
    embedded_common = embedded.get("common", {}).get("domains", [])
    embedded_darwin = embedded.get("darwin", {}).get("domains", [])

    cache_dir = output_dir / ".cache"
    cache_dir.mkdir(parents=True, exist_ok=True)

    def _fetch(u: str) -> str:
        return fetch_url_cached(
            u,
            cache_dir=cache_dir,
            ttl_hours=cache_ttl_hours,
            refresh=refresh,
            offline=offline,
        )

    lines_by_list: list[tuple[int, list[str]]] = []
    for item in filter_lists:
        url = item["url"]
        priority = int(item.get("priority", 5))
        raw_text = _fetch(url)
        expanded_lines = expand_filter_stream(url, raw_text, _fetch, visited=set(), depth=0)
        lines_by_list.append((priority, expanded_lines))

    whitelist_entries, block_entries, stats = compile_rules(
        lines_by_list=lines_by_list,
        embedded_common=embedded_common,
        embedded_darwin=embedded_darwin,
        max_rules=max_rules,
    )

    output_dir.mkdir(parents=True, exist_ok=True)

    wl_header = [
        "# Zen Privacy Whitelist for Shadowrocket (iOS)",
        f"# Entries: {len(whitelist_entries)} | Format: 2-column (no ,DIRECT)",
    ]
    wl_content = "\n".join(wl_header + whitelist_entries) + "\n"
    wl_path = output_dir / "zen-whitelist.list"
    wl_path.write_text(wl_content, encoding="utf-8", newline="\n")

    blk_header = [
        "# Zen Privacy Blocklist for Shadowrocket (iOS)",
        f"# Entries: {len(block_entries)} | Format: 2-column / no-resolve (no ,REJECT)",
    ]
    blk_content = "\n".join(blk_header + block_entries) + "\n"
    blk_path = output_dir / "zen-block.list"
    blk_path.write_text(blk_content, encoding="utf-8", newline="\n")

    stats.whitelist_file_lines = len(wl_header) + len(whitelist_entries)
    stats.block_file_lines = len(blk_header) + len(block_entries)

    (output_dir / "cosmetic.js").write_text(render_cosmetic_js(), encoding="utf-8", newline="\n")
    (output_dir / "zen-privacy.sgmodule").write_text(
        render_privacy_sgmodule(repo_raw_base, stats), encoding="utf-8", newline="\n"
    )
    (output_dir / "zen-cosmetic-optional.sgmodule").write_text(
        render_cosmetic_sgmodule(repo_raw_base), encoding="utf-8", newline="\n"
    )
    return stats


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    script_dir = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(
        description="Build Shadowrocket iOS modules from zen-desktop filter sources."
    )
    parser.add_argument(
        "--sources",
        type=Path,
        default=script_dir / "sources.json",
        help="Path to sources.json",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=script_dir,
        help="Directory for generated Shadowrocket files",
    )
    parser.add_argument(
        "--repo-raw-base",
        default=DEFAULT_REPO_RAW_BASE,
        help="GitHub Raw base URL pointing to the shadowrocket/ folder",
    )
    parser.add_argument(
        "--max-rules",
        type=int,
        default=DEFAULT_MAX_RULES,
        help="Safe total line ceiling across .list files (default: 65000)",
    )
    parser.add_argument(
        "--cache-ttl-hours",
        type=float,
        default=DEFAULT_CACHE_TTL_HOURS,
        help="Cache expiration time in hours (default: 24)",
    )
    parser.add_argument(
        "--refresh",
        action="store_true",
        help="Force re-download of all filter lists",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Use cached filter lists only without network requests",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    stats = build_all(
        sources_path=args.sources,
        output_dir=args.output_dir,
        repo_raw_base=args.repo_raw_base,
        max_rules=args.max_rules,
        cache_ttl_hours=args.cache_ttl_hours,
        refresh=args.refresh,
        offline=args.offline,
    )
    total_list_lines = stats.whitelist_file_lines + stats.block_file_lines
    print(
        f"Build complete: lists={stats.lists_loaded}, lines_read={stats.total_lines_read}, "
        f"badfilters={stats.badfilters_collected} (canceled={stats.badfilter_hits}), "
        f"whitelist={stats.whitelist_final}, block={stats.block_final}, "
        f"pruned_subdomains={stats.block_pruned_subdomains}, "
        f"protected_dropped={stats.block_protected_dropped}, "
        f"whitelist_shadowed={stats.block_whitelist_shadowed}, "
        f"capped_dropped={stats.block_capped_dropped}, "
        f"total_list_lines={total_list_lines}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
