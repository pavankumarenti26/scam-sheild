from urllib.parse import urlparse
import ipaddress
import re


SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "verification",
    "secure",
    "account",
    "update",
    "bank",
    "payment",
    "upi",
    "password",
    "otp",
    "kyc",
    "reward",
    "refund",
]

# Brands scammers copy. A brand in the domain is only a warning when the
# domain is not the brand's real website (see OFFICIAL_DOMAINS).
TRUSTED_BRANDS = [
    "sbi",
    "hdfc",
    "icici",
    "axisbank",
    "kotak",
    "paytm",
    "phonepe",
    "gpay",
    "paypal",
    "google",
    "microsoft",
    "amazon",
    "flipkart",
    "netflix",
    "whatsapp",
    "incometax",
    "rbi",
]

OFFICIAL_DOMAINS = [
    "sbi.co.in",
    "sbicard.com",
    "onlinesbi.sbi",
    "sbi.bank.in",
    "hdfcbank.com",
    "hdfc.bank.in",
    "icicibank.com",
    "icici.bank.in",
    "axisbank.com",
    "axis.bank.in",
    "kotak.com",
    "kotak.bank.in",
    "paytm.com",
    "phonepe.com",
    "pay.google.com",
    "google.com",
    "google.co.in",
    "paypal.com",
    "microsoft.com",
    "live.com",
    "amazon.in",
    "amazon.com",
    "flipkart.com",
    "netflix.com",
    "whatsapp.com",
    "incometax.gov.in",
    "rbi.org.in",
    "npci.org.in",
    "gov.in",
    "nic.in",
]

URL_SHORTENERS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "cutt.ly",
    "rb.gy",
    "ow.ly",
    "shorturl.at",
    "tiny.cc",
]

SUSPICIOUS_EXTENSIONS = [
    ".xyz",
    ".top",
    ".click",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".icu",
    ".buzz",
    ".rest",
    ".cam",
    ".sbs",
    ".cfd",
    ".zip",
    ".mov",
]


def _matches_domain(hostname, domain):
    return hostname == domain or hostname.endswith("." + domain)


def analyze_url(url: str):
    reasons = []
    score = 0

    url = (url or "").strip()

    # People often paste a link without http:// or https://
    has_scheme = bool(re.match(r"^[a-z][a-z0-9+.-]*://", url, re.IGNORECASE))
    full_url = url if has_scheme else "http://" + url

    # 1. Parse the URL
    try:
        parsed = urlparse(full_url)
        hostname = (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        hostname = ""

    if not url or not hostname or "." not in hostname and hostname != "localhost":
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            return {
                "risk_score": 0,
                "risk_level": "SAFE",
                "is_phishing": False,
                "is_valid": False,
                "reasons": ["This doesn't look like a web address. Check it and try again."]
            }

    url_lower = full_url.lower()
    is_official = any(_matches_domain(hostname, d) for d in OFFICIAL_DOMAINS)

    # 2. Check HTTPS
    if has_scheme and parsed.scheme.lower() != "https":
        score += 10
        reasons.append("Non-HTTPS URL")

    # 3. Check whether the URL uses an IP address
    is_ip = False
    try:
        ipaddress.ip_address(hostname)
        is_ip = True
        score += 30
        reasons.append("URL uses an IP address instead of a domain")
    except ValueError:
        pass

    # 4. "@" can hide the real address: http://sbi.co.in@evil.xyz
    if "@" in (parsed.netloc or ""):
        score += 30
        reasons.append("Contains @, which can hide the real address")

    # 5. Look-alike letters (punycode)
    if "xn--" in hostname:
        score += 20
        reasons.append("Uses look-alike characters in the domain")

    # 6. Shortened links hide where they go
    if any(_matches_domain(hostname, d) for d in URL_SHORTENERS):
        score += 15
        reasons.append("Shortened link hides the real address")

    brand_found = None
    if is_official:
        reasons.append("Official website of a known brand or government body")
    else:
        # 7. Suspicious words
        found_keywords = [k for k in SUSPICIOUS_KEYWORDS if k in url_lower]
        if found_keywords:
            score += min(20, len(found_keywords) * 5)
            reasons.append("Suspicious keywords: " + ", ".join(found_keywords))

        # 8. Brand name on a domain that isn't the brand's
        brand_found = next((b for b in TRUSTED_BRANDS if b in hostname), None)
        if brand_found:
            score += 25
            reasons.append(
                f"Possible {brand_found.upper()} brand impersonation "
                "(not the official website)"
            )

    # 9. Too many subdomains
    if hostname.count(".") >= 3 and not is_official and not is_ip:
        score += 15
        reasons.append("Unusually complex domain structure")

    # 10. Many hyphens, like sbi-kyc-update-login.com
    if hostname.count("-") >= 3:
        score += 10
        reasons.append("Many hyphens in the domain name")

    # 11. Suspicious domain extensions
    if any(hostname.endswith(ext) for ext in SUSPICIOUS_EXTENSIONS):
        score += 15
        reasons.append("Suspicious domain extension")

    # 12. A copied brand plus other warning signs is a classic phishing link
    other_signs = len(reasons) - (1 if not is_official and brand_found else 0)
    if not is_official and brand_found and other_signs >= 2:
        score += 15
        reasons.append("Brand name combined with other warning signs")

    # Keep score between 0 and 100
    score = min(score, 100)

    if score >= 80:
        risk_level = "CRITICAL"
    elif score >= 60:
        risk_level = "HIGH"
    elif score >= 30:
        risk_level = "CAUTION"
    else:
        risk_level = "SAFE"

    if not reasons:
        reasons.append("No common warning signs found in this link")

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "is_phishing": score >= 60,
        "is_valid": True,
        "hostname": hostname,
        "reasons": reasons
    }
