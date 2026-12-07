#!/usr/bin/env python3
"""Unit-test build_module.py logic and validate generated Shadowrocket iOS artifacts."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import ipaddress
import re
import subprocess
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import build_module

REQUIRED_APPLE_GITHUB_PROTECTED: tuple[str, ...] = (
    "apple.com",
    "icloud.com",
    "mzstatic.com",
    "push.apple.com",
    "captive.apple.com",
    "ocsp.apple.com",
    "github.com",
    "githubusercontent.com",
)

RE_DOMAIN_SUFFIX_LINE = re.compile(r"^DOMAIN-SUFFIX,([a-z0-9.-]+)$")
RE_IP_CIDR_LINE = re.compile(r"^IP-CIDR,([^,\s]+),no-resolve$")
RE_IP_CIDR6_LINE = re.compile(r"^IP-CIDR6,([^,\s]+),no-resolve$")


def run_unit_tests() -> None:
    """Verify $badfilter, pure-domain filtering, IP formatting, pruning, and safety guards."""
    synthetic_lines = [
        # $badfilter checks
        "||canceled-ad.example^",
        "||canceled-ad.example^$badfilter",
        "0.0.0.0 canceled-host.example",
        "||canceled-host.example^$badfilter",
        "||kept-ad.example^",
        # Whitelist checks
        "@@||safe-pure.example^",
        "@@||safe-path.example/ads^",
        "@@||safe-cond.example^$domain=other.example",
        # Unsafe/complex block rules that MUST be ignored
        "||example.org/ads/banner.js",
        "/^https?:\\/\\/ads\\.example\\.com\\/.*/",
        "||cond-domain.example^$domain=news.example",
        "||cond-3p.example^$third-party",
        "||cond-script.example^$script",
        "||cond-image.example^$image",
        "||cond-xhr.example^$xmlhttprequest",
        "||cond-rp.example^$removeparam=utm_source",
        "||cond-csp.example^$csp=script-src 'none'",
        "||cond-redir.example^$redirect=noopjs",
        # Valid hosts and IP rules
        "0.0.0.0 tracker-host.example # inline comment",
        "127.0.0.1 track2-host.example",
        "||93.184.216.34^",
        "||[2001:4860:4860::8888]^",
        "0.0.0.0 127.0.0.1",
        "0.0.0.0 localhost",
        # Subdomain pruning checks
        "||sub.pruneme.example^",
        "||deep.sub.pruneme.example^",
        "||pruneme.example^",
        # Protected Apple & GitHub checks (must never be blocked)
        "||apple.com^",
        "||push.apple.com^",
        "||icloud.com^",
        "||sub.icloud.com^",
        "||mzstatic.com^",
        "||captive.apple.com^",
        "||ocsp.apple.com^",
        "||github.com^",
        "||raw.githubusercontent.com^",
    ]

    wl, blk, stats = build_module.compile_rules(
        lines_by_list=[(1, synthetic_lines)],
        embedded_common=[],
        embedded_darwin=[],
        max_rules=65000,
    )

    wl_set = set(wl)
    blk_set = set(blk)

    assert "DOMAIN-SUFFIX,safe-pure.example" in wl_set, "Pure whitelist rule missing"
    assert "DOMAIN-SUFFIX,safe-path.example" not in wl_set, "Path whitelist rule leaked"
    assert "DOMAIN-SUFFIX,safe-cond.example" not in wl_set, "Conditional whitelist rule leaked"

    assert "DOMAIN-SUFFIX,kept-ad.example" in blk_set, "Valid pure-domain rule missing"
    assert "DOMAIN-SUFFIX,tracker-host.example" in blk_set, "0.0.0.0 hosts rule missing"
    assert "DOMAIN-SUFFIX,track2-host.example" in blk_set, "127.0.0.1 hosts rule missing"
    assert "IP-CIDR,93.184.216.34/32,no-resolve" in blk_set, "IPv4 rule missing"
    assert "IP-CIDR6,2001:4860:4860::8888/128,no-resolve" in blk_set, "IPv6 rule missing"

    for forbidden in (
        "DOMAIN-SUFFIX,canceled-ad.example",
        "DOMAIN-SUFFIX,canceled-host.example",
        "DOMAIN-SUFFIX,example.org",
        "DOMAIN-SUFFIX,cond-domain.example",
        "DOMAIN-SUFFIX,cond-3p.example",
        "DOMAIN-SUFFIX,cond-script.example",
        "DOMAIN-SUFFIX,cond-image.example",
        "DOMAIN-SUFFIX,cond-xhr.example",
        "DOMAIN-SUFFIX,cond-rp.example",
        "DOMAIN-SUFFIX,cond-csp.example",
        "DOMAIN-SUFFIX,cond-redir.example",
        "DOMAIN-SUFFIX,sub.pruneme.example",
        "DOMAIN-SUFFIX,deep.sub.pruneme.example",
        "DOMAIN-SUFFIX,apple.com",
        "DOMAIN-SUFFIX,push.apple.com",
        "DOMAIN-SUFFIX,icloud.com",
        "DOMAIN-SUFFIX,sub.icloud.com",
        "DOMAIN-SUFFIX,mzstatic.com",
        "DOMAIN-SUFFIX,captive.apple.com",
        "DOMAIN-SUFFIX,ocsp.apple.com",
        "DOMAIN-SUFFIX,github.com",
        "DOMAIN-SUFFIX,raw.githubusercontent.com",
    ):
        assert forbidden not in blk_set, f"Forbidden/pruned/canceled entry present: {forbidden}"

    assert "DOMAIN-SUFFIX,pruneme.example" in blk_set, "Parent domain missing after pruning"
    assert stats.block_pruned_subdomains >= 2, "Subdomain pruning counter did not increment"


def validate_list_file(path: Path, is_blocklist: bool = False) -> tuple[int, int]:
    """Validate Shadowrocket .list syntax, 2-column format, uniqueness, and pruning."""
    lines = path.read_text(encoding="utf-8").splitlines()
    seen_rules: set[str] = set()
    domains: set[str] = set()
    rule_count = 0

    for lineno, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        assert ",REJECT" not in line and ",DIRECT" not in line, (
            f"{path.name}:{lineno} must not contain ,REJECT or ,DIRECT: {line}"
        )
        assert line not in seen_rules, f"{path.name}:{lineno} duplicate rule: {line}"
        seen_rules.add(line)

        m_dom = RE_DOMAIN_SUFFIX_LINE.match(line)
        if m_dom:
            dom = m_dom.group(1)
            assert build_module.is_valid_rfc1123_domain(dom), (
                f"{path.name}:{lineno} invalid RFC-1123 domain: {dom}"
            )
            if is_blocklist:
                assert not build_module.is_domain_or_subdomain(
                    dom, REQUIRED_APPLE_GITHUB_PROTECTED
                ), f"{path.name}:{lineno} blocks protected Apple/GitHub domain: {dom}"
            domains.add(dom)
            rule_count += 1
            continue

        m_ip4 = RE_IP_CIDR_LINE.match(line)
        if m_ip4:
            net = ipaddress.ip_network(m_ip4.group(1), strict=True)
            assert net.version == 4 and net.prefixlen == 32 and net.is_global, (
                f"{path.name}:{lineno} invalid IP-CIDR: {line}"
            )
            rule_count += 1
            continue

        m_ip6 = RE_IP_CIDR6_LINE.match(line)
        if m_ip6:
            net = ipaddress.ip_network(m_ip6.group(1), strict=True)
            assert net.version == 6 and net.prefixlen == 128 and net.is_global, (
                f"{path.name}:{lineno} invalid IP-CIDR6: {line}"
            )
            rule_count += 1
            continue

        raise AssertionError(f"{path.name}:{lineno} unsupported Shadowrocket syntax: {line}")

    # Verify zero unpruned subdomains remain
    for dom in domains:
        parts = dom.split(".")
        for i in range(1, len(parts)):
            parent = ".".join(parts[i:])
            assert parent not in domains, (
                f"{path.name} contains unpruned subdomain {dom} covered by {parent}"
            )

    return len(lines), rule_count


def validate_privacy_sgmodule(path: Path) -> None:
    """Validate main zen-privacy.sgmodule structure and rule ordering."""
    text = path.read_text(encoding="utf-8")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    assert "#!name=Zen Privacy" in lines, "Missing #!name=Zen Privacy"
    assert any(l.startswith("#!desc=") for l in lines), "Missing #!desc="
    assert "#!system=ios" in lines, "Missing #!system=ios"
    assert "[MITM]" not in text, "zen-privacy.sgmodule must NOT contain [MITM]"
    assert "[Rule]" in lines, "Missing [Rule] section"

    direct_idx = next(
        (i for i, l in enumerate(lines) if l.startswith("RULE-SET,") and l.endswith(",DIRECT")),
        -1,
    )
    reject_idx = next(
        (i for i, l in enumerate(lines) if l.startswith("RULE-SET,") and l.endswith(",REJECT")),
        -1,
    )
    assert direct_idx != -1 and reject_idx != -1, "Missing DIRECT or REJECT RULE-SET lines"
    assert direct_idx < reject_idx, "Whitelist RULE-SET (,DIRECT) must precede blocklist (,REJECT)"


def validate_cosmetic_sgmodule(path: Path, js_path: Path) -> None:
    """Validate optional Safari cosmetic module and absence of global MITM wildcard."""
    assert js_path.exists() and js_path.stat().st_size > 100, "Missing or empty cosmetic.js"
    js_text = js_path.read_text(encoding="utf-8")
    assert "$done(" in js_text and "$response" in js_text, "cosmetic.js missing Shadowrocket hooks"

    text = path.read_text(encoding="utf-8")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    assert any(l.startswith("#!name=") for l in lines), "Missing #!name= in cosmetic module"
    assert any(l.startswith("#!desc=") for l in lines), "Missing #!desc= in cosmetic module"
    assert "#!system=ios" in lines, "Missing #!system=ios in cosmetic module"
    for section in ("[Header Rewrite]", "[Script]", "[MITM]"):
        assert section in lines, f"Missing {section} in cosmetic module"
    assert "Content-Security-Policy" in text, "Missing CSP header removal in cosmetic module"
    assert "cosmetic.js" in text, "Missing cosmetic.js reference in [Script]"

    mitm_lines = [l for l in lines if l.startswith("hostname")]
    assert len(mitm_lines) == 1, "Expected exactly one [MITM] hostname line"
    assert "*" not in mitm_lines[0], f"MITM hostname must not contain wildcard '*': {mitm_lines[0]}"


def validate_gitignore_cache(repo_root: Path) -> None:
    """Verify shadowrocket/.cache/ is ignored by Git."""
    res = subprocess.run(
        ["git", "check-ignore", "shadowrocket/.cache/"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, (
        f"shadowrocket/.cache/ is not ignored by git (stderr={res.stderr.strip()})"
    )


def main() -> int:
    run_unit_tests()

    required_files = [
        SCRIPT_DIR / "sources.json",
        SCRIPT_DIR / "build_module.py",
        SCRIPT_DIR / "validate.py",
        SCRIPT_DIR / "zen-whitelist.list",
        SCRIPT_DIR / "zen-block.list",
        SCRIPT_DIR / "zen-privacy.sgmodule",
        SCRIPT_DIR / "zen-cosmetic-optional.sgmodule",
        SCRIPT_DIR / "cosmetic.js",
    ]
    for path in required_files:
        assert path.exists() and path.stat().st_size > 0, f"Missing or empty output file: {path}"

    wl_lines, wl_rules = validate_list_file(SCRIPT_DIR / "zen-whitelist.list", is_blocklist=False)
    blk_lines, blk_rules = validate_list_file(SCRIPT_DIR / "zen-block.list", is_blocklist=True)

    assert blk_rules > 1000, f"Unexpectedly low blocklist rule count: {blk_rules}"
    total_lines = wl_lines + blk_lines
    assert total_lines < 65000, f"Total .list lines ({total_lines}) must be < 65000"

    validate_privacy_sgmodule(SCRIPT_DIR / "zen-privacy.sgmodule")
    validate_cosmetic_sgmodule(
        SCRIPT_DIR / "zen-cosmetic-optional.sgmodule",
        SCRIPT_DIR / "cosmetic.js",
    )

    repo_root = SCRIPT_DIR.parent
    if (repo_root / ".git").exists():
        validate_gitignore_cache(repo_root)

    print(
        f"VALIDATION PASSED: unit_tests=OK, whitelist={wl_rules} rules ({wl_lines} lines), "
        f"block={blk_rules} rules ({blk_lines} lines), total_list_lines={total_lines} (<65000), "
        f"modules=OK, cache_gitignored=OK"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
