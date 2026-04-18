import math
import re
import unicodedata
from urllib.parse import urlparse

import tldextract

# ── Column order must match training artifact (classifier.pkl) ─────────────
FEATURE_COLUMNS = [
    "url_length",
    "digit_to_letter_ratio",
    "count_at",
    "count_qmark",
    "count_hyphen",
    "count_equal",
    "has_ip_address",
    "has_punycode",
    "has_https",
    "subdomain_count",
    "dot_depth",
    "host_entropy",
    "path_segments",
    "query_param_count",
    "max_label_len",
    "special_char_ratio",
    "suspicious_tld",
    "phish_keyword_hits",
    "brand_typosquat_score",
    "brand_in_subdomain_path_score",
    "double_slash_in_path",
    "port_in_url",
    "longest_digit_run",
    "mixed_script_domain",
    "hyphen_ratio_host",
    "entropy_full_url",
]

# Brands commonly impersonated (subset used for lexical / edit-distance features)
BRAND_NAMES = frozenset(
    {
        "google",
        "gmail",
        "youtube",
        "facebook",
        "instagram",
        "twitter",
        "x",
        "paypal",
        "amazon",
        "apple",
        "microsoft",
        "netflix",
        "linkedin",
        "github",
        "yahoo",
        "ebay",
        "dropbox",
        "spotify",
        "adobe",
        "chase",
        "wellsfargo",
        "bankofamerica",
        "citibank",
        "hsbc",
        "steam",
        "roblox",
        "discord",
        "snapchat",
        "tiktok",
        "whatsapp",
        "flipkart",
        "paytm",
        "hdfc",
        "icici",
        "sbi",
        "stripe",
        "coinbase",
        "binance",
        "outlook",
        "office",
        "icloud",
        "openai",
        "nvidia",
        "intel",
    }
)

# High-risk TLDs frequently abused for phishing (numeric score 0–1)
SUSPICIOUS_TLD_HINTS = frozenset(
    {
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "xyz",
        "top",
        "work",
        "click",
        "link",
        "buzz",
        "zip",
        "mov",
        "cam",
        "cyou",
        "rest",
        "surf",
        "monster",
    }
)

PHISH_PATH_KEYWORDS = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "secure",
    "account",
    "update",
    "confirm",
    "wallet",
    "billing",
    "password",
    "recover",
    "auth",
    "session",
    "banking",
    "suspended",
    "locked",
    "customer",
    "support",
    "oauth",
    "token",
)

IPV4_PATTERN = re.compile(
    r"(([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.){3}"
    r"([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])"
)


def _normalize_url(url: str) -> str:
    url = str(url).strip()
    if not url:
        return ""
    if "://" not in url:
        return f"https://{url}"
    return url


def normalize_url(url: str) -> str:
    """Public helper — same logic as feature extraction (default https if scheme omitted)."""
    return _normalize_url(url)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    ent = 0.0
    for c in freq.values():
        p = c / n
        ent -= p * math.log2(p)
    return float(ent)


def levenshtein_distance(s1: str, s2: str) -> int:
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if not s2:
        return len(s1)
    prev = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        curr = [i + 1]
        for j, c2 in enumerate(s2):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (c1 != c2)))
        prev = curr
    return prev[-1]


_DIGIT_LETTER_MAP = str.maketrans("01345", "oiaas")


def _normalize_domain_for_brand(domain: str) -> str:
    return domain.lower().translate(_DIGIT_LETTER_MAP)


def _brand_typosquat_score(domain: str, suffix: str) -> float:
    """
    0 = registered domain is clearly a known brand (legit spelling).
    Higher = suspiciously close to a brand name while not being that brand's exact token.
    """
    d = domain.lower()
    if not d:
        return 0.0
    nd = _normalize_domain_for_brand(d)
    best = 0.0
    for brand in BRAND_NAMES:
        if d == brand or nd == brand:
            return 0.0
        dist = levenshtein_distance(nd, brand)
        max_len = max(len(nd), len(brand), 1)
        sim = 1.0 - min(dist / max_len, 1.0)
        if dist <= 2 and abs(len(nd) - len(brand)) <= 2:
            best = max(best, sim)
        elif dist <= 3 and len(nd) >= 4:
            best = max(best, sim * 0.85)
    # Penalize punycode-heavy or very short lookalikes less aggressively
    if suffix in SUSPICIOUS_TLD_HINTS:
        best = min(1.0, best + 0.05)
    return float(min(best, 1.0))


def _brand_subdomain_path_score(
    domain: str, subdomain: str, path_lower: str, query_lower: str
) -> float:
    """Brand tokens in subdomain/path while the registered domain is different."""
    dom = domain.lower()
    sub_parts = subdomain.lower().split(".")
    score = 0.0
    for brand in BRAND_NAMES:
        if dom == brand:
            continue
        in_sub = brand in sub_parts
        in_path = (
            f"/{brand}" in path_lower
            or f"/{brand}/" in path_lower
            or path_lower.rstrip("/").endswith(f"/{brand}")
        )
        in_q = f"{brand}=" in query_lower or f"&{brand}=" in query_lower or query_lower.startswith(f"{brand}=")
        if in_sub:
            score = max(score, 0.95)
        if in_path or in_q:
            score = max(score, 0.78)
    return float(min(score, 1.0))


def _mixed_script_domain(host: str) -> int:
    scripts = set()
    for ch in host:
        if not ch.isalpha():
            continue
        try:
            name = unicodedata.name(ch, "")
            if "LATIN" in name:
                scripts.add("LATIN")
            elif "CYRILLIC" in name:
                scripts.add("CYRILLIC")
            elif "GREEK" in name:
                scripts.add("GREEK")
        except Exception:
            pass
    return int(len(scripts) > 1)


def _longest_digit_run(s: str) -> int:
    best = cur = 0
    for ch in s:
        if ch.isdigit():
            cur += 1
            best = max(best, cur)
        else:
            cur = 0
    return best


def _special_char_ratio(s: str) -> float:
    if not s:
        return 0.0
    n = sum(1 for ch in s if not ch.isalnum() and ch not in ":/.-_%")
    return float(n / len(s))


def validate_url(url: str):
    raw = str(url or "").strip()
    if not raw:
        return False, "No URL provided."
    normalized = _normalize_url(raw)
    if normalized.startswith("http:/") and not normalized.startswith("http://"):
        return False, "Only one slash after http: instead of //."
    if normalized.startswith("https:/") and not normalized.startswith("https://"):
        return False, "Only one slash after https: instead of //."
    if " " in normalized:
        return False, "Spaces are not allowed (should be encoded as %20)."
    if any(ch in normalized for ch in "<>\"{}|\\^`"):
        return False, "Invalid characters are not allowed in URLs."

    try:
        parsed = urlparse(normalized)
    except ValueError:
        return False, "Could not parse URL."

    if not parsed.netloc:
        return False, "No domain name provided."

    host = parsed.netloc
    if ":" in host:
        port = host.split(":", 1)[1].split("/")[0]
        if port and not port.isdigit():
            return False, "Port must be a number (e.g., :443)."

    if normalized.endswith("&") or normalized.endswith("?"):
        return False, "Ends with dangling & (incomplete parameter)."

    return True, ""


def extract_features(url: str):
    normalized_url = _normalize_url(url)
    try:
        parsed = urlparse(normalized_url)
    except ValueError:
        cleaned = normalized_url.replace("[", "").replace("]", "")
        parsed = urlparse(cleaned)
        normalized_url = cleaned

    host = parsed.netloc.lower()
    path_q = f"{parsed.path}{parsed.params}{parsed.query}{parsed.fragment}".lower()
    path_lower = parsed.path.lower()
    query_lower = parsed.query.lower()
    raw_lower = normalized_url.lower()

    digit_count = sum(ch.isdigit() for ch in raw_lower)
    letter_count = sum(ch.isalpha() for ch in raw_lower)
    ratio = digit_count / max(letter_count, 1)

    ext = tldextract.extract(normalized_url)
    subdomain_count = len([x for x in ext.subdomain.split(".") if x])
    dot_depth = normalized_url.count(".")
    reg_domain = ext.domain.lower()
    suffix = ext.suffix.lower()

    # Path / query structure
    path_segments = max(0, len([p for p in parsed.path.split("/") if p]))
    if parsed.query.strip():
        query_param_count = len([x for x in parsed.query.split("&") if x.strip()])
    else:
        query_param_count = 0

    labels = host.split(":")[0].split(".")
    max_label_len = max((len(lb) for lb in labels), default=0)

    host_only = host.split(":")[0]
    hyphen_ratio_host = 0.0
    if host_only:
        hyphen_ratio_host = host_only.count("-") / max(len(host_only), 1)

    suspicious_tld = 0.0
    if suffix:
        tld_last = suffix.split(".")[-1]
        if tld_last in SUSPICIOUS_TLD_HINTS:
            suspicious_tld = 1.0
        elif suffix.count(".") >= 1 and any(
            p in SUSPICIOUS_TLD_HINTS for p in suffix.split(".")
        ):
            suspicious_tld = 0.7

    phish_kw = 0
    for kw in PHISH_PATH_KEYWORDS:
        if kw in path_q:
            phish_kw += 1
    phish_keyword_hits = min(phish_kw, 12)

    port_in_url = int(":" in parsed.netloc and parsed.netloc.count(":") >= 1)
    if port_in_url:
        rest = parsed.netloc.rsplit(":", 1)[-1]
        if not rest.isdigit():
            port_in_url = 0

    path_part = parsed.path or ""
    double_slash_in_path = int("//" in path_part[1:]) if len(path_part) > 1 else 0

    feature_dict = {
        "url_length": len(normalized_url),
        "digit_to_letter_ratio": float(ratio),
        "count_at": normalized_url.count("@"),
        "count_qmark": normalized_url.count("?"),
        "count_hyphen": normalized_url.count("-"),
        "count_equal": normalized_url.count("="),
        "has_ip_address": int(bool(IPV4_PATTERN.search(host))),
        "has_punycode": int("xn--" in host or "xn--" in path_q),
        "has_https": int(parsed.scheme.lower() == "https"),
        "subdomain_count": subdomain_count,
        "dot_depth": dot_depth,
        "host_entropy": shannon_entropy(host_only),
        "path_segments": path_segments,
        "query_param_count": query_param_count,
        "max_label_len": max_label_len,
        "special_char_ratio": _special_char_ratio(normalized_url),
        "suspicious_tld": suspicious_tld,
        "phish_keyword_hits": phish_keyword_hits,
        "brand_typosquat_score": _brand_typosquat_score(reg_domain, suffix),
        "brand_in_subdomain_path_score": _brand_subdomain_path_score(
            reg_domain, ext.subdomain, path_lower, query_lower
        ),
        "double_slash_in_path": double_slash_in_path,
        "port_in_url": port_in_url,
        "longest_digit_run": _longest_digit_run(normalized_url),
        "mixed_script_domain": _mixed_script_domain(host_only),
        "hyphen_ratio_host": float(hyphen_ratio_host),
        "entropy_full_url": shannon_entropy(normalized_url),
    }

    feature_list = [feature_dict[col] for col in FEATURE_COLUMNS]
    return feature_list, feature_dict
