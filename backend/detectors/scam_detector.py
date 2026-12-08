"""
Scam language rules for ScamShield.

Each rule adds points once, with a reason the user can read. Rules cover
English plus Hindi and Telugu typed in English letters (Hinglish and
Tenglish), because that is how many scam messages in India are written.

The rules were tuned on real scam messages published by Indian banks,
police and fraud-awareness sites, and on genuine messages in the formats
banks, shops and friends really use (see tests/real_examples.py).
"""

import re


def _any(*parts):
    return re.compile("|".join(parts))


# ------------------------------------------------------------
# Money
# ------------------------------------------------------------

# Asking you to pay or send money. An amount on its own is not a request:
# "Rs 500 debited from A/c XX1234" is a normal bank alert.
MONEY_REQUEST = _any(
    r"\b(pay|deposit)\b",
    r"\b(send|transfer)\b[^.!?\n]{0,15}(money|amount|funds|savings|payment|upi|₹|\brs\b|\d)",
    r"\bbank transfer\b",
    r"\b(fee|fees|charges|penalty)\b",
    # Hinglish / Tenglish: "5000 bhej do", "paise bhejo", "dabbulu pampandi"
    r"\b(paise|paisa|rupay|rupaye|amount|\d+)\s*(bhej do|bhejdo|bhejo|bhejiye|bhej dijiye|bhejna|bhej\b|"
    r"transfer kar do|transfer karo|transfer kardo)",
    r"\bpay kar(o|do|na|ein)\b",
    r"\b(dabbulu|money)\s*(pampu|pampandi|veyyandi)",
)

# "₹25 lakh", "Rs. 500", "2000/-", "500 rupees", "10,000"
AMOUNT = _any(
    r"(₹|\brs\.?|\binr)\s?\d",
    r"\b\d[\d,.]*\s?(/-|rs\b|rupees|lakh|lakhs|crore)",
)

# Money being offered to you
MONEY_OFFER = re.compile(
    r"\b(won|win|winner|earn|earning|claim|received|refund|eligible|loan|prize|"
    r"cashback|reward|rewards|bonus|salary|income|daily|kamaye|kamao)\b"
)

# ------------------------------------------------------------
# Pressure and impersonation
# ------------------------------------------------------------

URGENCY = _any(
    r"\b(immediately|urgent|urgently|right now|quickly|hurry|emergency|"
    r"as soon as possible|asap|last chance|act now|update now|apply now|start now|join now|tonight)\b",
    r"\b(within|in) (just )?\d+ (hours?|hrs?|minutes?|mins?)\b",
    r"\b(today itself|expire today|today!|today\.|expiry today|today expiry|will be today)",
    r"\bnow or\b",
    # Hinglish / Tenglish
    r"\b(turant|jaldi|fauran|foran|abhi ke abhi|aaj hi|aaj raat|ventane|tondaraga|ippude|"
    r"ee roju|ee rathri)\b",
)

FAMILY_IMPERSONATION = _any(
    r"\b(i'm|i am|this is) your (son|daughter|brother|sister|dad|father|mom|mother)\b",
    r"\bthis is your friend\b",
    r"\bthis is me\b",
    r"\blost my phone\b",
    r"\bnew number\b",
    r"\b(mera|meri) (phone|mobile) (kho|gum|kharab|toot)",
    r"\b(mera|ye mera|yeh mera) naya number\b",
    r"\b(naa|na) phone poyindi\b",
    r"\b(idi|ee) naa kotha number\b",
)

AUTHORITY_NAMES = (
    r"sbi|state bank|hdfc|icici|axis bank|kotak|pnb|bank of baroda|canara|"
    r"union bank|rbi|reserve bank|bank|customer care|paytm|phonepe|google pay|gpay|"
    r"income tax|police|cyber cell|cyber police|cbi|enforcement directorate|"
    r"narcotics|ncb|customs|trai|fedex|courier|sebi|uidai|aadhaar|army|crpf|bsf"
)
AUTHORITY_MENTION = re.compile(r"\b(" + AUTHORITY_NAMES + r")\b")

# "I am a SBI bank", "this is HDFC customer care", "calling from RBI",
# "bank se bol raha hoon", "bank nundi matladutunna"
AUTHORITY_CLAIM = _any(
    r"\b(i am|i'm|this is|we are|calling from|message from)\b[^.!?\n]{0,25}\b("
    + AUTHORITY_NAMES + r")\b",
    r"\b(" + AUTHORITY_NAMES + r")\b[^.!?\n]{0,15}\b(se bol (raha|rahi)|nundi matlad|"
    r"nunchi matlad|se call kar)",
)

THINGS_AT_RISK = (
    r"account|a/c|card|debit card|credit card|atm card|sim|kyc|pan|pancard|aadhaar|"
    r"upi|wallet|number|connection|service|supply|electricity|netbanking|yono|"
    r"khata|bijli"
)
BAD_STATES = (
    r"block(ed)?|suspen\w*|deactivat\w*|freez\w*|frozen|clos(e|ed)|disabled|"
    r"expired?|cancel(l)?ed|disconnect\w*|terminat\w*|cut off|locked|"
    # Hinglish / Tenglish
    r"block ho\w*|band ho\w*|band kar\w*|kaat\w*|kat jaye\w*|block avthundi|"
    r"block ayyindi|block chesam|aapi vest\w*|cut avthundi|cut ho\w*|kat ho\w*"
)

# "your account will be blocked", "we have blocked your debit card",
# "aapka account block ho jayega"
THREAT = _any(
    r"\b(" + THINGS_AT_RISK + r")\b[^.!?\n]{0,30}\b(" + BAD_STATES + r")",
    r"\b(" + BAD_STATES + r")\b[^.!?\n]{0,30}\b(" + THINGS_AT_RISK + r")\b",
    r"\b(police case|legal action|arrest|penalty|court case|fir)\b",
)

# "pay 2000 for unlock", "to reactivate", "processing fee"
FEE_TO_FIX = _any(
    r"\b(to|for)\s+(unlock|unblock|reactivat\w*|activat\w*|restor\w*|releas\w*)\b",
    r"\b(processing|verification|registration|unlock|release|clearance)\s+(fee|charge|charges)\b",
)

SECRECY = _any(
    r"\b(don't|do not|dont) tell (anyone|mom|dad|anybody)\b",
    r"\bkeep (this|it) (a )?secret\b",
    r"\b(don't|do not|dont) (disconnect|cut) (the )?call\b",
    r"\bstay on (the )?(video )?call\b",
    r"\b(on|over|join) (a )?(skype|video call)\b",
    r"\b(kisi|kisiko|kisi ko|papa|mummy|mumma|ghar) (ko )?(bhi )?mat batana\b",
    r"\bevariki (cheppaku|cheppakandi)\b",
)

# ------------------------------------------------------------
# Secrets: OTP, PIN, passwords
# ------------------------------------------------------------

SECRET_INFO = r"otp|one time password|verification code|pin|upi pin|cvv|password|card number"
SECRET_INFO_PATTERN = re.compile(r"\b(" + SECRET_INFO + r")\b")

# "share the OTP", "send me your PIN", "OTP bata do", "OTP cheppandi"
SECRET_REQUEST = _any(
    r"\b(share|send|tell|give|provide|forward|read out|confirm|enter)\b[^.!?\n]{0,30}\b("
    + SECRET_INFO + r")\b",
    r"\b(" + SECRET_INFO + r")\b[^.!?\n]{0,30}\b(share|send|tell|give|provide|forward)\b",
    r"\b(" + SECRET_INFO + r")\b\s*(bata|batao|batado|bata do|bataiye|bhej|bhejo|"
    r"share karo|share kar do|cheppandi|cheppu|pampandi|pampu)",
)
NEGATIONS = ("do not", "don't", "dont", "never", "not to", "mat ")
# Delivery OTPs are meant to be shown to the delivery partner at the door
DELIVERY_OTP = re.compile(r"\bdelivery (partner|agent|executive|boy|person)\b|\bat the door\b|\bat your doorstep\b")


# "Share the OTP to cancel this transaction": banks never ask for this
OTP_TO_CANCEL = re.compile(r"\b(otp|pin|code)\b[^.!?\n]{0,25}\bto (cancel|stop|reverse|block|unblock|avoid|refund)\b")


def asks_for_secret(text):
    """True when the text asks for an OTP/PIN, not when it warns never to share one."""
    for match in SECRET_REQUEST.finditer(text):
        before = text[max(0, match.start() - 15):match.start() + 12]
        after = text[match.start():match.end() + 60]
        if any(word in before for word in NEGATIONS) or DELIVERY_OTP.search(after):
            continue
        return True
    return False


# ------------------------------------------------------------
# Scam types
# ------------------------------------------------------------

KYC = _any(
    r"\bkyc\b[^.!?\n]{0,30}\b(update|expir|pending|verif|incomplete|not updated|suspend|block)",
    r"\b(update|complete|verify)\b[^.!?\n]{0,15}\bkyc\b",
    r"\bupdate (your )?(pan|pancard|aadhaar|account|details)\b",
    r"\blink (your )?(pan|aadhaar)\b",
    r"\baadhaar update\b",
)

LOTTERY = re.compile(
    r"\b(lucky draw|lottery|jackpot|you have won|you won|you've won|kbc|"
    r"aapne jeete|aap jeet gaye)\b"
    r"|\byour (mobile )?number (is|has been|was) (selected|chosen)\b"
    r"|\bselected (for|as) (a |the )?(winner|free|prize|gift)"
)
PRIZE = _any(
    r"\b(winner|prize|cashback|gift)\b",
    r"\bfree (iphone|phone|mobile|laptop|bike|car|gift|recharge)\b",
    r"\beligible for\b[^.!?\n]{0,30}\brefund\b",
    r"\b(get|claim|receive) (your |the )?refund\b",
)

# Reward points "expiring today" (SBI / YONO reward scams)
REWARD_POINTS = re.compile(
    r"\brewards?\s*points?\b[^\n]{0,80}\b(expire\w*|expiry|redeem|convert)\b"
    r"|\b(redeem|convert)\b[^\n]{0,40}\breward"
)

JOB = _any(
    r"\bwork[- ]from[- ]home\b",
    r"\bpart[- ]time (job|work|opportunity|income|reviewer\w*|hiring)\b",
    r"\bearn\b[^.!?\n]{0,25}\b(daily|per day|a day|weekly|/day)\b",
    r"₹?\d[\d,]*\s*/\s*day\b",
    r"\bdaily (income|earning)\b",
    r"\blimited (vacanc\w*|seats)\b",
    r"\b(like|subscribe)\b[^.!?\n]{0,20}\b(youtube|videos?|channels?)\b",
    r"\b(per|each) (like|task|review|video)\b",
    r"\brate (hotels|products|apps)\b",
    r"\b(filling|fill) surveys?\b",
    r"\btasks? take\b",
    r"\bsimple tasks?\b",
    r"\b(ghar baithe|roz kamaye|roz kamao|ghar se kaam)\b",
    r"\b(intlo nunche|roju) (sampadinchandi|sampadinchu)\b",
)
JOB_EXTRA = re.compile(r"\bno experience (needed|required)\b|\breply yes\b|\bfrom your (phone|mobile)\b"
                       r"|\bno (investment|interview) (needed|required)\b")

INVESTMENT_PARTS = (
    r"\bguaranteed\b[^.!?\n]{0,20}\b(returns?|profits?|income)\b",
    r"\b(returns?|profits?)\b[^.!?\n]{0,15}\bguaranteed\b",
    r"\bdouble your (money|investment)\b",
    r"\b\d+\s?% (daily |weekly |monthly )?(returns?|profits?)\b",
    r"\binvest\b[^.!?\n]{0,40}\b(get|earn|receive)\b[^.!?\n]{0,30}(₹|rs|lakh|crore|\d)",
    r"\bvip (stock|trading|investment|group|club|plan)\b",
    r"\b(stock|trading|share market) tips\b",
    r"\b(exclusive|institutional) ipo\b|\bipo allotment\b",
    r"\b(crypto|bitcoin|forex|usdt)\b[^.!?\n]{0,40}\b(profit|returns?|earn)\b",
    r"\bpaisa double\b|\bpaise double\b",
    r"\bpre-?ipo\b",
    r"\b\d+x (profit|returns?|money)\b",
    r"\bmembers (made|earned|are earning|earning)\b",
)
INVESTMENT_PATTERNS = [re.compile(part) for part in INVESTMENT_PARTS]
INVESTMENT = _any(*INVESTMENT_PARTS)

LOAN = re.compile(
    r"\b(instant|pre-?approved|personal) loan\b|\bloan (up ?to|of|approved)\b"
)

PARCEL = re.compile(
    r"\b(parcel|package|shipment|courier|consignment|india post)\b[^.!?\n]{0,40}"
    r"\b(fail\w*|waiting|held|hold|pending|undeliver\w*|returned|customs|"
    r"address|reschedul\w*|confirm\w*|seized|illegal|drugs)\b"
)

UTILITY = _any(
    r"\b(electricity|power|gas|water|bijli|current|karent)\b[^.!?\n]{0,60}"
    r"\b(disconnect\w*|cut off|cut|suspen\w*|stopped|kaat\w*|kat jaye\w*|band ho\w*|"
    r"band kar\w*|aapi vest\w*)",
)

# Fake police / CBI / customs "digital arrest"
DIGITAL_ARREST = _any(
    r"\bdigital(ly)? arrest\w*\b",
    r"\b(arrest warrant|under arrest|non-?bailable)\b",
    r"\b(police|cbi|customs|narcotics|ncb|cyber (cell|police)|enforcement directorate|crime branch|trai|"
    r"department of telecom|dot)\b"
    r"[^\n]{0,80}\b(drugs|money laundering|illegal\w*|seized|case against you|case registered|"
    r"fir|warrant|investigation)\b",
    r"\b(parcel|package)\b[^\n]{0,60}\b(drugs|passports|illegal items|contraband)\b",
    r"\b(illegal\w*|money laundering|drugs|tax evasion|terror\w*)\b[^\n]{0,80}\b(police|cbi|customs|ncb|"
    r"crime branch|enforcement directorate|arrest\w*)\b",
    r"\b(aadhaar|pan|sim)\b[^.!?\n]{0,40}\b(used|misused)\b[^.!?\n]{0,40}\b(illegal\w*|crime|fraud|"
    r"money laundering)",
)

# "Move your money to a safe / RBI supervision / verification account"
SAFE_ACCOUNT = re.compile(
    r"\b(safe|secret|supervision|verification|rbi|escrow)\s+(supervision\s+)?account\b"
    r"|\bverify your (funds|money|savings)\b"
)

# Traffic challan with a payment link
CHALLAN = re.compile(r"\b(e-?challan|challan|traffic (fine|violation)|overspeeding|speeding (offence|fine))\b")

# "I sent you money by mistake, please return it"
WRONG_TRANSFER = _any(
    r"\b(sent|transferred|paid)\b[^.!?\n]{0,30}\b(by mistake|accidentally|wrongly)\b",
    r"\b(accidentally|mistakenly|wrongly)\b[^.!?\n]{0,15}\b(sent|transferred|paid)\b",
    r"\bgalti se\b[^.!?\n]{0,30}\b(bhej|transfer|aa gaye|chale gaye)",
)

# Scan a QR code / approve a request / enter UPI PIN "to receive" money
RECEIVE_TRICK = _any(
    r"\b(scan|approve|accept)\b[^.!?\n]{0,40}\b(qr|request|collect|code)\b[^.!?\n]{0,40}"
    r"\b(receive|refund|get|credit|advance|payment)\b",
    r"\b(scan|approve|accept)\b[^.!?\n]{0,30}\b(to receive|to get)\b",
    r"\benter (your )?(upi )?pin\b[^.!?\n]{0,30}\b(receive|get|credit|refund)\b",
    r"\bapprove the upi request\b",
)

# APK files and remote-control apps: no bank or company asks for these by SMS
REMOTE_APP = _any(
    r"\.apk\b|\bapk( file)?\b",
    r"\b(anydesk|teamviewer|quicksupport|quick support|rustdesk|airdroid)\b",
)
SCREEN_SHARE = re.compile(r"\bshare (your |the )?(phone |mobile )?screen\b|\bscreen ?shar\w* app\b")
APP_INSTALL = re.compile(r"\b(install|download)\b[^.!?\n]{0,30}\bapp\b")
APP_STORE = re.compile(r"\b(play ?store|app ?store)\b")

# Government scheme money "pending" (PM Kisan, scholarships, subsidies)
GOV_SCHEME = re.compile(
    r"\b(pm[- ]?kisan|scholarship|subsidy|ayushman|pension|yojana)\b[^\n]{0,60}"
    r"\b(pending|blocked|stopped|stuck|on hold|update|claim|link)"
)

# Moving the chat to Telegram (common in job and investment scams)
TELEGRAM = re.compile(r"\bt\.me/\w+|\b(telegram)\b[^.!?\n]{0,20}(@\w+|\bjoin\b|\bcontact\b|\bmessage\b|\bdm\b)"
                      r"|\b(join|contact|message|dm)\b[^.!?\n]{0,20}\btelegram\b")

GUARANTEED = re.compile(r"\bguarantee(d)?\b|\b100% (safe|sure|profit)\b|\bno risk\b|\brisk[- ]free\b")

# Words that show a utility message is about a payment, not planned maintenance
UTILITY_BILL = re.compile(r"\b(bill|payment|due|pending|not paid|unpaid|not update\w*)\b")
MAINTENANCE = re.compile(r"\b(maintenance|scheduled|shutdown|repair work)\b")

MONEY_WORDS = re.compile(r"₹|\brs\b|\b(money|amount|upi|paise|paisa|rupees|gpay|phonepe|paytm)\b")

# "Call this number", "contact support", "WhatsApp 98xxxxxxxx".
# Toll-free 1800 numbers are what real banks print, so they don't count.
CALL_NUMBER = _any(
    r"\b(call|contact|whatsapp|message)\b[^.!?\n]{0,12}\b(this number|support|"
    r"customer (care|support)|helpline|officer|executive)\b",
    r"\b(call|contact|whatsapp|contact with)\b[^.!?\n]{0,25}(\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}\b",
    r"\b(officer|executive|helpline)\b[^.!?\n]{0,10}(\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}\b",
    r"\bsampark kare\w*\b",
    r"(\+91[\s-]?)?\b[6-9]\d{4}[\s-]?\d{5}\b[^.!?\n]{0,12}\b(call|whatsapp|contact|sampark)",
    # Robocalls: "Press 1 to talk to customs officer"
    r"\bpress \d\b[^.!?\n]{0,20}\b(talk|speak|connect|customer|officer|executive)",
)

CLAIM = _any(
    r"\b(click|tap|open)\b[^.!?\n]{0,25}\b(claim|redeem|receive|collect)\b",
    r"\bto claim\b",
)

LINK = _any(
    r"https?://\S+",
    r"\bwww\.\S+",
    r"\b(bit\.ly|bitly\.ws|surl\.li|tinyurl\.com|is\.gd|cutt\.ly|rb\.gy)/\S*",
    r"\[link\]",
    r"\bclick (here|the link|below|on the link|link)\b",
    r"(?<![@\w.-])[a-z0-9-]+(\.[a-z0-9-]+)*\.(in|com|xyz|top|online|site|info|link|live|co\.in|gv|org|net|ws|ly|li|gd|me|io|cc|club|shop|store|app|vip|icu|buzz|cfd|sbs)\b(/\S*)?",
)

# Official websites: a link to one of these is not a warning sign
OFFICIAL_HOST = re.compile(
    r"([a-z0-9-]+\.)*(gov\.in|nic\.in|sbi|onlinesbi\.sbi|sbi\.co\.in|hdfcbank\.com|"
    r"icicibank\.com|axisbank\.com|kotak\.com|amazon\.in|flipkart\.com|irctc\.co\.in|"
    r"paytm\.com|phonepe\.com|npci\.org\.in|rbi\.org\.in|google\.com|youtube\.com)"
)


# ------------------------------------------------------------
# Clean-up before matching
# ------------------------------------------------------------

def normalise(text):
    """Undo tricks scammers use to dodge filters: R'ewards, S.B.I, P’lease."""
    text = (text or "").lower()
    text = text.replace("’", "'").replace("‘", "'").replace("`", "'")
    # Apostrophes stuck inside words: r'ewards -> rewards (keeps don't, i'm)
    text = re.sub(r"(?<=\b[a-z])'(?=[a-z]{3,})", "", text)
    text = re.sub(r"(?<=[a-z])'(?=[a-z]{3,})", "", text)
    # Dotted letters: s.b.i -> sbi
    text = re.sub(r"\b(?:[a-z]\.){2,}[a-z]?\b", lambda m: m.group(0).replace(".", ""), text)
    text = re.sub(r"\s+", " ", text)
    return text


def _host(link):
    host = re.sub(r"^https?://", "", link)
    host = re.sub(r"^www\.", "", host)
    return re.split(r"[/?#:\s]", host, maxsplit=1)[0].strip(".,;)")


def _links(text):
    """All links in the text, split into (official, other)."""
    official, other = [], []
    for match in LINK.finditer(text):
        link = match.group(0)
        if link in ("[link]",) or link.startswith("click"):
            other.append(link)
        elif OFFICIAL_HOST.fullmatch(_host(link)):
            official.append(link)
        else:
            other.append(link)
    return official, other


AMOUNT_VALUE = re.compile(
    r"(?:₹|\brs\.?|\binr)\s?(\d[\d,]*(?:\.\d+)?)\s*(lakh|lakhs|crore)?"
    r"|\b(\d[\d,]*(?:\.\d+)?)\s?(lakh|lakhs|crore|/-|rs\b|rupees)"
)


AMOUNT_RANGE = re.compile(r"(?:₹|\brs\.?|\binr)\s?\d[\d,]*\s*(?:-|–|to)\s*(?:₹|rs\.?\s?)?(\d[\d,]*)")


def _largest_amount(text):
    largest = 0.0
    for m in AMOUNT_RANGE.finditer(text):
        try:
            largest = max(largest, float(m.group(1).replace(",", "")))
        except ValueError:
            pass
    for m in AMOUNT_VALUE.finditer(text):
        number = m.group(1) or m.group(3)
        unit = m.group(2) or m.group(4) or ""
        try:
            value = float(number.replace(",", ""))
        except ValueError:
            continue
        if unit.startswith("lakh"):
            value *= 100_000
        elif unit == "crore":
            value *= 10_000_000
        largest = max(largest, value)
    return largest


# ------------------------------------------------------------
# Scoring
# ------------------------------------------------------------

def analyze_text(text: str):
    text_lower = normalise(text)

    score = 0
    reasons = []
    strong_signals = 0

    def add(points, reason, strong=True):
        nonlocal score, strong_signals
        score += points
        reasons.append(reason)
        if strong:
            strong_signals += 1

    official_links, links = _links(text_lower)
    has_link = bool(links)
    only_official_links = bool(official_links) and not links
    largest_amount = _largest_amount(text_lower)
    offers_money = largest_amount >= 5000 and bool(MONEY_OFFER.search(text_lower))
    urgency = bool(URGENCY.search(text_lower))
    call_number = bool(CALL_NUMBER.search(text_lower))

    # Money or payment request
    if MONEY_REQUEST.search(text_lower):
        add(25, "Money or payment request")

    # Urgency
    if urgency:
        add(20, "Urgency or emergency pressure")

    # Pretending to be family or a friend
    if FAMILY_IMPERSONATION.search(text_lower):
        add(20, "Possible family or friend impersonation")

    # Pretending to be a bank, app or official. A message that only links to
    # the official website (parivahan.gov.in, sbi.co.in) isn't counted.
    authority_claim = bool(AUTHORITY_CLAIM.search(text_lower))
    if authority_claim:
        add(20, "Claims to be a bank, payment app or official")

    # Fake police / CBI / customs
    digital_arrest = bool(DIGITAL_ARREST.search(text_lower))
    if digital_arrest:
        add(45, "Fake police, CBI or customs case ('digital arrest')")

    # Move money to a "safe" account
    if SAFE_ACCOUNT.search(text_lower):
        add(40, "Asks you to move money to a 'safe' or 'verification' account")

    # Threat to cut off electricity, gas or water over a bill.
    # Planned maintenance notices are not threats.
    utility = False
    if UTILITY.search(text_lower) and not MAINTENANCE.search(text_lower):
        if UTILITY_BILL.search(text_lower) or urgency or call_number:
            utility = True
            add(35, "Threat to cut off electricity, gas or water")

    # Threats about an account, card or SIM
    threat = bool(THREAT.search(text_lower))
    if threat and not utility:
        add(25, "Threat that an account, card or service will be blocked")

    # Fee to unlock or restore something
    if FEE_TO_FIX.search(text_lower):
        add(20, "Asks for a fee to unlock or restore something")

    # Secrecy, or "stay on the call"
    if SECRECY.search(text_lower):
        add(15, "Asks you to keep it secret or stay on the call")

    # OTP, PIN, CVV or password
    if asks_for_secret(text_lower):
        add(40, "Asks for an OTP, PIN, CVV or password")
        if OTP_TO_CANCEL.search(text_lower):
            add(20, "Says sharing the OTP will cancel or stop a payment (banks never ask this)")
    elif SECRET_INFO_PATTERN.search(text_lower) and not DELIVERY_OTP.search(text_lower):
        add(10, "Mentions an OTP, PIN or password", strong=False)

    # KYC or account update
    kyc = bool(KYC.search(text_lower))
    if kyc:
        add(20, "KYC or account update request")

    # Government scheme money "pending"
    gov_scheme = bool(GOV_SCHEME.search(text_lower))
    if gov_scheme:
        add(25, "Government scheme payment 'pending' or needing an update")

    # Remote-control apps, APK files, screen sharing
    remote_app = bool(REMOTE_APP.search(text_lower))
    if remote_app:
        add(45, "Asks you to install an APK or a remote-control app (AnyDesk, TeamViewer)")
    elif SCREEN_SHARE.search(text_lower):
        add(15, "Asks you to share your screen", strong=False)
    app_install = remote_app or bool(
        APP_INSTALL.search(text_lower) and not APP_STORE.search(text_lower)
    )
    if app_install and not remote_app:
        add(10, "Asks you to install an app from a message", strong=False)

    # Lottery, prizes, rewards
    lottery = bool(LOTTERY.search(text_lower))
    reward_points = bool(REWARD_POINTS.search(text_lower)) and (has_link or app_install or urgency)
    if lottery:
        add(50, "Prize or lottery win you never entered")
    elif reward_points:
        add(30, "Reward points 'about to expire' to make you act")
    prize = bool(PRIZE.search(text_lower)) and not lottery and not reward_points
    if prize:
        add(20, "Prize, refund, cashback or reward offer")

    # Jobs that are too good to be true
    if JOB.search(text_lower):
        add(45, "Job or earning offer that sounds too good to be true")
        if JOB_EXTRA.search(text_lower):
            add(15, "No experience needed, earn from your phone", strong=False)

    # Investments with guaranteed or unrealistic returns
    investment_hits = sum(1 for pattern in INVESTMENT_PATTERNS if pattern.search(text_lower))
    if investment_hits:
        add(45, "Investment with guaranteed or unrealistic returns")
        if investment_hits >= 2:
            add(15, "Several investment-scam promises together", strong=False)

    if GUARANTEED.search(text_lower):
        add(15, "Promises guaranteed or risk-free money")

    # Chat moved to Telegram
    if TELEGRAM.search(text_lower):
        add(20, "Moves the conversation to Telegram")

    # Instant loan offers
    if LOAN.search(text_lower):
        add(35, "Unsolicited instant loan offer")

    # Fake parcel or delivery problem
    parcel = bool(PARCEL.search(text_lower))
    if parcel and not digital_arrest:
        add(35, "Parcel or delivery problem you didn't expect")

    # Traffic challan with a payment link that isn't the official site
    challan = bool(CHALLAN.search(text_lower)) and has_link
    if challan:
        add(35, "Traffic challan with a payment link that isn't parivahan.gov.in")

    # "Sent by mistake, please return"
    if WRONG_TRANSFER.search(text_lower) and (largest_amount or MONEY_WORDS.search(text_lower)):
        add(40, "Claims money was sent to you by mistake")

    # Scan a QR / approve a request / enter PIN to receive money
    if RECEIVE_TRICK.search(text_lower):
        add(60, "Asks you to scan a QR code, approve a request or enter your PIN to receive money "
                "(you never need to do that to receive money)")

    # A large amount of money offered to you
    if offers_money:
        add(15, "Offers you a large amount of money")

    # Asks you to claim money
    claim = bool(CLAIM.search(text_lower))
    if claim:
        add(25, "Asks you to claim money or a prize")

    # Call or message a number
    if call_number:
        add(15, "Asks you to call or message a number or 'support'")

    # Link to click
    if has_link:
        add(15, "Contains a link to click")
        if (threat or utility or kyc or parcel or lottery or claim or reward_points
                or challan or app_install or gov_scheme or prize):
            add(15, "Link to fix a problem or collect money")

    # A bank or official named alongside other scam signs. On its own, or in
    # an ordinary bill reminder, a bank name is normal.
    if (not authority_claim and AUTHORITY_MENTION.search(text_lower)
            and not only_official_links and strong_signals >= 2):
        add(10, "Uses the name of a bank, payment app or official", strong=False)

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
