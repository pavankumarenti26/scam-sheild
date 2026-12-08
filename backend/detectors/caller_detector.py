import re


def analyze_caller(number: str):
    """
    Check basic phone-number formatting for ScamShield.

    A phone number alone cannot prove that a caller is a scammer.
    Use this result as a limited signal, not as proof of fraud.
    """

    if not isinstance(number, str) or not number.strip():
        return {
            "caller_risk": 0,
            "risk_level": "SAFE",
            "is_suspicious": False,
            "reasons": ["No phone number provided"]
        }

    original = number.strip()
    cleaned = re.sub(r"[\s()-]", "", original)

    if not re.fullmatch(r"\+?\d+", cleaned):
        return {
            "caller_risk": 0,
            "risk_level": "SAFE",
            "is_suspicious": False,
            "reasons": ["Invalid phone number formatting; risk cannot be determined"]
        }

    digits = cleaned.lstrip("+")

    # Reject impossible international lengths as a format warning.
    if cleaned.startswith("+"):
        valid_length = 8 <= len(digits) <= 15
    elif digits.startswith("0"):
        # Indian numbers are often written with a leading 0: 09876543210
        # Landlines with STD codes are 11 digits too: 04023456789
        valid_length = len(digits) == 11
    elif digits.startswith("1800") or digits.startswith("1860"):
        # Indian toll-free and shared-cost numbers
        valid_length = 10 <= len(digits) <= 11
    else:
        # Accept a 10-digit number without a country code.
        valid_length = len(digits) == 10

    risk = 0
    reasons = []

    if not valid_length:
        risk += 15
        reasons.append("Phone number has an unusual length")

    # A repeated-digit pattern is only a weak signal.
    local = digits[-10:]
    if len(digits) >= 8 and len(set(local)) <= 2:
        risk += 10
        reasons.append("Phone number contains highly repetitive digits")
    elif local in "01234567890123456789" or local in "98765432109876543210":
        risk += 10
        reasons.append("Phone number is a simple sequence of digits")

    # Premium-rate style prefixes
    if re.match(r"^(1900|900|976)", digits):
        risk += 15
        reasons.append("Number looks like a premium-rate line")

    risk = min(risk, 30)
    level = "CAUTION" if risk >= 20 else "SAFE"

    if not reasons:
        reasons.append("No major number-format risk detected")

    return {
        "caller_risk": risk,
        "risk_level": level,
        "is_suspicious": risk >= 20,
        "reasons": reasons
    }
