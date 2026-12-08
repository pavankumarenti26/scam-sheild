import re


# ------------------------------------------------------------
# Scam language rules
# Each rule adds points once, with a reason the user can read.
# ------------------------------------------------------------

# Asking you to pay or send money. An amount on its own is not a request:
# "Rs 500 debited from A/c XX1234" is a normal bank alert.
MONEY_REQUEST_PATTERN = re.compile(
    r"\b(pay|deposit)\b"
    r"|\b(send|transfer)\b[^.!?\n]{0,15}"
    r"(money|amount|funds|payment|upi|₹|\brs\b|\d)"
    r"|\bbank transfer\b"
    r"|\b(fee|fees|charges)\b"
)

# "₹25 lakh", "Rs. 500", "2000/-", "500 rupees", "10,000"
AMOUNT_PATTERN = re.compile(
    r"(₹|\brs\.?|\binr)\s?\d"
    r"|\b\d[\d,.]*\s?(/-|rs\b|rupees|lakh|lakhs|crore)"
)

# Money being offered to you
MONEY_OFFER_WORDS = re.compile(
    r"\b(won|win|winner|earn|earning|claim|received|refund|eligible|"
    r"loan|prize|cashback|reward|bonus|salary|income|daily)\b"
)

LOTTERY_PATTERN = re.compile(
    r"\b(lucky draw|lottery|jackpot|you have won|you won|you've won|kbc)\b"
)

JOB_PATTERN = re.compile(
    r"work from home|part[- ]time job|earn\b[^.!?\n]{0,25}\b(daily|per day|a day|weekly)"
    r"|daily (income|earning)|limited vacanc|like (youtube )?videos|simple tasks?"
)

LOAN_PATTERN = re.compile(
    r"\b(instant|pre-?approved|personal) loan\b|\bloan (up ?to|of|approved)\b"
)

PARCEL_PATTERN = re.compile(
    r"\b(parcel|package|shipment|courier|consignment|india post)\b[^.!?\n]{0,40}"
    r"\b(fail\w*|waiting|held|hold|pending|undeliver\w*|returned|customs|"
    r"address|reschedul\w*|confirm\w*)\b"
)

UTILITY_PATTERN = re.compile(
    r"\b(electricity|power|gas|water)\b[^.!?\n]{0,40}"
    r"\b(disconnect\w*|cut off|cut|suspend\w*|stopped)\b"
)

# "Call this number", "contact support", "WhatsApp 98xxxxxxxx".
# Toll-free 1800 numbers are what real banks print, so they don't count.
CALL_NUMBER_PATTERN = re.compile(
    r"\b(call|contact|whatsapp|message)\b[^.!?\n]{0,12}\b"
    r"(this number|support|customer (care|support)|helpline|officer|executive)\b"
    r"|\b(call|contact|whatsapp)\b[^.!?\n]{0,15}(\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}\b"
)

CLAIM_PATTERN = re.compile(
    r"\b(click|tap|open)\b[^.!?\n]{0,25}\b(claim|redeem|receive|collect)\b"
    r"|\bto claim\b"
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
    "apply now",
    "now or",
    "tonight",
    "today.",
    "today!",
    "expire today",
    "within 2 hours",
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
    r"trai|fedex"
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
    r"aadhaar|upi|wallet|number|connection|service|supply|electricity|"
    r"netbanking|yono"
)

BAD_STATES = (
    r"block(ed)?|suspend(ed)?|deactivat\w*|freez\w*|frozen|"
    r"clos(e|ed)|disabled|expired?|cancel(l)?ed|disconnect\w*|terminat\w*|"
    r"cut off|deactivated|locked"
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
    "winner",
    "prize",
    "reward points",
    "cashback",
    "refund",
    "gift",
]

LINK_PATTERN = re.compile(
    r"https?://|www\.|bit\.ly|\[link\]|click (here|the link|below|on the link)"
    r"|\b[a-z0-9-]+\.(in|com|xyz|top|online|site|info|link|live|co\.in)\b(?!@)"
)


def analyze_text(text: str):
    text_lower = text.lower().replace("’", "'")

    score = 0
    reasons = []
    strong_signals = 0

    def add(points, reason, strong=True):
        nonlocal score, strong_signals
        score += points
        reasons.append(reason)
        if strong:
            strong_signals += 1

    has_link = bool(LINK_PATTERN.search(text_lower))
    offers_money = bool(
        AMOUNT_PATTERN.search(text_lower) and MONEY_OFFER_WORDS.search(text_lower)
    )

    # Money or payment request
    if MONEY_REQUEST_PATTERN.search(text_lower):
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
        add(10, "Mentions a bank, payment app or official", strong=False)

    # Threat to cut off electricity, gas or water
    utility_threat = bool(UTILITY_PATTERN.search(text_lower))
    if utility_threat:
        add(35, "Threat to cut off electricity, gas or water")

    # Threats about an account, card or SIM
    threat = (
        THREAT_PATTERN.search(text_lower)
        or any(phrase in text_lower for phrase in THREAT_PHRASES)
    )
    if threat and not utility_threat:
        add(25, "Threat that an account, card or service will be blocked")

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
        add(10, "Mentions an OTP, PIN or password", strong=False)

    # KYC or account update
    kyc = any(word in text_lower for word in KYC_WORDS)
    if kyc:
        add(20, "KYC or account update request")

    # Lottery or lucky draw you never entered
    lottery = bool(LOTTERY_PATTERN.search(text_lower))
    if lottery:
        add(50, "Prize or lottery win you never entered")
    elif any(word in text_lower for word in PRIZE_WORDS):
        add(20, "Prize, refund, cashback or reward offer")

    # Job offers that are too good to be true
    if JOB_PATTERN.search(text_lower):
        add(45, "Job or earning offer that sounds too good to be true")

    # Instant loan offers
    if LOAN_PATTERN.search(text_lower):
        add(35, "Unsolicited instant loan offer")

    # Fake parcel or delivery problem
    parcel = bool(PARCEL_PATTERN.search(text_lower))
    if parcel:
        add(35, "Parcel or delivery problem you didn't expect")

    # A large amount of money offered to you
    if offers_money:
        add(15, "Offers you a large amount of money")

    # Asks you to claim money
    claim = bool(CLAIM_PATTERN.search(text_lower))
    if claim:
        add(25, "Asks you to claim money or a prize")

    # Call or message a number
    if CALL_NUMBER_PATTERN.search(text_lower):
        add(15, "Asks you to call or message a number or 'support'")

    # Link to click
    if has_link:
        add(15, "Contains a link to click")
        if threat or utility_threat or kyc or parcel or lottery or claim:
            add(15, "Link to fix a problem or collect money")

    # Several tactics together are a strong sign of a scam
    if strong_signals >= 3:
        add(10, "Several scam tactics used together", strong=False)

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
