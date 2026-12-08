import re


# ------------------------------------------------------------
# Scam language rules
# Each rule adds points once, with a reason the user can read.
# ------------------------------------------------------------

MONEY_WORDS = [
    "send money",
    "transfer money",
    "bank transfer",
    "payment",
    "rupees",
    "upi",
    "deposit",
    "fee",
    "charges",
]

# "pay 2000", "₹2000", "Rs. 500", "2000/-", "500 rupees"
AMOUNT_PATTERN = re.compile(
    r"(₹|\brs\.?|\binr)\s?\d"
    r"|\b\d[\d,]*\s?(/-|rs\b|rupees)"
    r"|\bpay\b"
)

URGENCY_WORDS = [
    "immediately",
    "urgent",
    "right now",
    "quickly",
    "as soon as possible",
    "hurry",
    "emergency",
    "within 24 hours",
    "today itself",
    "last chance",
    "act now",
    "update now",
    "now or",
    "tonight",
]

FAMILY_IMPERSONATION = [
    "i'm your son",
    "i am your son",
    "i'm your brother",
    "i am your brother",
    "i'm your daughter",
    "i am your daughter",
    "this is your friend",
    "i'm your dad",
    "i am your dad",
    "this is me",
    "lost my phone",
    "new number",
]

# Banks, payment apps and officials that scammers pretend to be
AUTHORITY_NAMES = (
    r"sbi|state bank|hdfc|icici|axis bank|kotak|pnb|bank of baroda|"
    r"canara|union bank|rbi|reserve bank|bank|customer care|"
    r"paytm|phonepe|google pay|gpay|income tax|police|cyber cell|"
    r"trai|courier|fedex|electricity"
)

AUTHORITY_MENTION = re.compile(r"\b(" + AUTHORITY_NAMES + r")\b")

# "I am a SBI bank", "this is HDFC customer care", "calling from RBI"
AUTHORITY_CLAIM = re.compile(
    r"\b(i am|i'm|this is|we are|calling from|message from)\b"
    r"[^.!?\n]{0,25}\b(" + AUTHORITY_NAMES + r")\b"
)

THREAT_PHRASES = [
    "police case",
    "legal action",
    "arrest",
    "penalty",
]

THINGS_AT_RISK = (
    r"account|card|debit card|credit card|atm card|sim|kyc|pan|"
    r"aadhaar|upi|wallet|number|connection|service"
)

BAD_STATES = (
    r"block(ed)?|suspend(ed)?|deactivat\w*|freez\w*|frozen|"
    r"clos(e|ed)|disabled|expired?|cancel(l)?ed|disconnect\w*|terminat\w*"
)

# "your account will be blocked" or "we have blocked your debit card"
THREAT_PATTERN = re.compile(
    r"\b(" + THINGS_AT_RISK + r")\b[^.!?\n]{0,30}\b(" + BAD_STATES + r")\b"
    r"|\b(" + BAD_STATES + r")\b[^.!?\n]{0,30}\b(" + THINGS_AT_RISK + r")\b"
)

# "pay 2000 for unlock", "to reactivate", "processing fee"
FEE_TO_FIX_PATTERN = re.compile(
    r"\b(to|for)\s+(unlock|unblock|reactivat\w*|activat\w*|restor\w*|releas\w*)\b"
    r"|\b(processing|verification|registration|unlock|release|clearance)\s+(fee|charge|charges)\b"
)

SECRECY_WORDS = [
    "don't tell anyone",
    "do not tell anyone",
    "keep this secret",
    "don't tell mom",
    "don't tell dad",
    "keep it secret",
]

SECRET_INFO = r"otp|one time password|verification code|pin|cvv|password|card number"

SECRET_INFO_PATTERN = re.compile(r"\b(" + SECRET_INFO + r")\b")

# "share the OTP", "send me your PIN", "OTP ... tell me"
SECRET_REQUEST_PATTERN = re.compile(
    r"\b(share|send|tell|give|provide|forward|read out|confirm|enter)\b"
    r"[^.!?\n]{0,30}\b(" + SECRET_INFO + r")\b"
    r"|\b(" + SECRET_INFO + r")\b[^.!?\n]{0,30}\b(share|send|tell|give|provide|forward)\b"
)

NEGATIONS = ("do not", "don't", "dont", "never", "not to")


def asks_for_secret(text):
    """True when the text asks for an OTP/PIN, not when it warns never to share one."""
    for match in SECRET_REQUEST_PATTERN.finditer(text):
        before = text[max(0, match.start() - 15):match.start() + 12]
        if not any(word in before for word in NEGATIONS):
            return True
    return False

KYC_WORDS = [
    "kyc",
    "update your pan",
    "link your pan",
    "aadhaar update",
    "update your account",
]

PRIZE_WORDS = [
    "lottery",
    "you have won",
    "you won",
    "winner",
    "prize",
    "lucky draw",
    "reward points",
    "cashback",
    "refund",
]

LINK_PATTERN = re.compile(
    r"https?://|www\.|bit\.ly|click (here|the link|below|on the link)"
)


def analyze_text(text: str):
    text_lower = text.lower().replace("’", "'")

    score = 0
    reasons = []

    def add(points, reason):
        nonlocal score
        score += points
        reasons.append(reason)

    # Money or payment request
    if (
        any(word in text_lower for word in MONEY_WORDS)
        or AMOUNT_PATTERN.search(text_lower)
    ):
        add(25, "Money or payment request")

    # Urgency
    if any(word in text_lower for word in URGENCY_WORDS):
        add(20, "Urgency or emergency pressure")

    # Pretending to be family or a friend
    if any(phrase in text_lower for phrase in FAMILY_IMPERSONATION):
        add(20, "Possible family or friend impersonation")

    # Pretending to be a bank, app or official
    if AUTHORITY_CLAIM.search(text_lower):
        add(20, "Claims to be a bank, payment app or official")
    elif AUTHORITY_MENTION.search(text_lower):
        add(10, "Mentions a bank, payment app or official")

    # Threats about an account, card or SIM
    if (
        THREAT_PATTERN.search(text_lower)
        or any(phrase in text_lower for phrase in THREAT_PHRASES)
    ):
        add(20, "Threat that an account, card or service will be blocked")

    # Fee to unlock or restore something
    if FEE_TO_FIX_PATTERN.search(text_lower):
        add(20, "Asks for a fee to unlock or restore something")

    # Secrecy
    if any(phrase in text_lower for phrase in SECRECY_WORDS):
        add(15, "Request for secrecy")

    # OTP, PIN, CVV or password
    if asks_for_secret(text_lower):
        add(40, "Asks for an OTP, PIN, CVV or password")
    elif SECRET_INFO_PATTERN.search(text_lower):
        add(10, "Mentions an OTP, PIN or password")

    # KYC or account update
    if any(word in text_lower for word in KYC_WORDS):
        add(15, "KYC or account update request")

    # Prize or lottery
    if any(word in text_lower for word in PRIZE_WORDS):
        add(20, "Prize, lottery, refund or reward offer")

    # Link to click
    if LINK_PATTERN.search(text_lower):
        add(10, "Contains a link to click")

    # Limit score to 100
    score = min(score, 100)

    # Risk level
    if score >= 80:
        risk_level = "CRITICAL"
    elif score >= 60:
        risk_level = "HIGH"
    elif score >= 30:
        risk_level = "CAUTION"
    else:
        risk_level = "SAFE"

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "is_scam": score >= 60,
        "reasons": reasons
    }
