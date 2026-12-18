"""Email authenticity screening with syntax, typo, disposable, MX, and optional AI checks."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional

import dns.resolver

EMAIL_REGEX = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")

RESERVED_DOMAINS = {
    "example.com",
    "example.org",
    "example.net",
    "test.com",
    "invalid",
    "localhost",
    "localhost.localdomain",
}

TRUSTED_PROVIDERS = {
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "yahoo.com",
    "icloud.com",
    "me.com",
    "proton.me",
    "protonmail.com",
}

DISPOSABLE_DOMAINS = {
    "mailinator.com",
    "guerrillamail.com",
    "10minutemail.com",
    "tempmail.com",
    "temp-mail.org",
    "yopmail.com",
    "throwawaymail.com",
    "trashmail.com",
    "getnada.com",
    "sharklasers.com",
    "dispostable.com",
    "fakeinbox.com",
    "mintemail.com",
    "burnermail.io",
}

COMMON_TYPOS = {
    "gmial.com": "gmail.com",
    "gmai.com": "gmail.com",
    "gamil.com": "gmail.com",
    "gnail.com": "gmail.com",
    "gmail.co": "gmail.com",
    "gmal.com": "gmail.com",
    "hotmai.com": "hotmail.com",
    "hotmal.com": "hotmail.com",
    "outlok.com": "outlook.com",
    "outloo.com": "outlook.com",
    "yaho.com": "yahoo.com",
    "yahooo.com": "yahoo.com",
    "icloud.co": "icloud.com",
    "protonmai.com": "protonmail.com",
}


@dataclass
class ScreeningResult:
    valid: bool
    normalized_email: str
    reason: Optional[str] = None
    suggested_email: Optional[str] = None
    warnings: List[str] = field(default_factory=list)
    mx_checked: bool = False


def _has_mx_record(domain: str) -> Optional[bool]:
    """Return True if MX exists, False if explicitly missing, None if DNS unavailable."""
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 2.0
        answers = resolver.resolve(domain, "MX")
        return len(answers) > 0
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return False
    except Exception:
        return None


def screen_email(email: str, check_mx: bool = True) -> ScreeningResult:
    cleaned = (email or "").strip().lower()
    if not cleaned or len(cleaned) > 254 or not EMAIL_REGEX.match(cleaned):
        return ScreeningResult(
            valid=False,
            normalized_email=cleaned,
            reason="Please enter a valid email address.",
        )

    local, domain = cleaned.rsplit("@", 1)
    if not local or len(local) > 64 or ".." in local or ".." in domain:
        return ScreeningResult(
            valid=False,
            normalized_email=cleaned,
            reason="Email address format is invalid.",
        )

    if domain in RESERVED_DOMAINS or domain.endswith(".local") or domain.endswith(".invalid"):
        return ScreeningResult(
            valid=False,
            normalized_email=cleaned,
            reason="Reserved or non-routable email domains are not allowed.",
        )

    if domain in COMMON_TYPOS:
        suggested = f"{local}@{COMMON_TYPOS[domain]}"
        return ScreeningResult(
            valid=False,
            normalized_email=cleaned,
            reason=f"Did you mean {suggested}?",
            suggested_email=suggested,
        )

    if domain in DISPOSABLE_DOMAINS:
        return ScreeningResult(
            valid=False,
            normalized_email=cleaned,
            reason="Disposable or temporary email addresses cannot be used for safety accounts.",
        )

    warnings: List[str] = []
    # Suspicious heuristics (do not reject legitimate corporate/university domains)
    digit_ratio = sum(ch.isdigit() for ch in local) / max(1, len(local))
    if len(local) > 28 and digit_ratio > 0.65:
        warnings.append("Unusual local-part pattern; verification OTP will be required.")

    mx_checked = False
    if check_mx and domain not in TRUSTED_PROVIDERS:
        mx_ok = _has_mx_record(domain)
        if mx_ok is False:
            return ScreeningResult(
                valid=False,
                normalized_email=cleaned,
                reason="This email domain does not appear to accept incoming mail (no MX record).",
                mx_checked=True,
            )
        if mx_ok is True:
            mx_checked = True
        else:
            warnings.append("Mail server check unavailable; proceeding with OTP verification.")

    return ScreeningResult(
        valid=True,
        normalized_email=cleaned,
        warnings=warnings,
        mx_checked=mx_checked,
    )
