"""
Real-example tests for ScamShield.

Run the detectors directly:
    python tests/real_examples.py

Run the same checks against a running server (local or Render):
    python tests/real_examples.py --live https://scam-sheild-i9fz.onrender.com

Sources of the examples:
- Scam SMS: examples published by Indian fraud-awareness sites
  (scamdekho.in, razorpay.com, tradebrains.in, moneylife.in), plus one
  message a user received.
- Genuine messages: written in the real formats Indian banks, shops,
  colleges and friends use.
- Phishing links: reported links from the public Phishing.Database
  project (github.com/mitchellkrogza/Phishing.Database). They are only
  read as text here, never opened.
- Audio: tests/samples (scam calls and a normal call, made with a
  text-to-speech voice) and real human speech from Whisper's own test
  files (JFK speech), fetched in --live mode.
"""

import json
import sys
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))

RISKY = ("HIGH", "CRITICAL")

SCAM_MESSAGES = [
    "Dear customer, your electricity will be disconnected tonight due to pending bill. Contact support immediately.",
    "Your bank account will be blocked if KYC is not updated today. Click the link below.",
    "Your parcel is waiting for address confirmation. Click here to reschedule delivery.",
    "Congratulations! You have won ₹25 lakh in our lucky draw.",
    "Work from home and earn ₹5000 daily. Limited vacancies available.",
    "Get personal loan up to ₹5 lakh instantly. Apply now.",
    "You received ₹10,000 in your UPI account. Click here to claim.",
    "Your SIM will be deactivated within 24 hours. Contact support immediately.",
    "Dear user, your bank account will be blocked today. Update KYC immediately.",
    "Your electricity service will be disconnected tonight. Call customer support.",
    "Congratulations! You have won ₹10 lakh in our lucky draw.",
    "Your parcel delivery failed. Click here to reschedule delivery.",
    "Dear customer, your bank KYC will expire in 24 hours. Update now: kycupdate-sbi.in",
    "Dear customer, your KYC has expired. Update now to avoid account suspension: [link]",
    "Dear Customer, Your electricity bill is due, Your power supply will be cut off tonight if you don't pay now: bill-update.co.in",
    "Your gas supply will be disconnected tonight at 9:30pm unless you update your bill right now. Call this number.",
    "I am a sbi bank we have blocked your debit card so pay 2000/- for unlock",
]

# Flagged at least CAUTION (not High): ambiguous on their own
CAUTION_MESSAGES = [
    "You are eligible for an income tax refund of ₹15,000.",
]

GENUINE_MESSAGES = [
    "Rs.500.00 debited from A/c XX1234 on 08-12-26 to VPA swiggy@icici (UPI Ref No 634512345678). Not you? Call 18001234 - SBI",
    "482913 is your OTP for login to HDFC Bank NetBanking. Do not share it with anyone. -HDFC Bank",
    "Your Amazon order #405-1234567 has been shipped and will arrive tomorrow. Track: amazon.in/track",
    "Your Swiggy order is out for delivery. Your delivery partner Ravi will reach in 10 mins.",
    "Dear student, mid-semester exams start on 15 Dec. Check the timetable on the college website. - MRCET",
    "Hey, are we still meeting at 5 pm today for the project?",
    "Mom, I'll be late today, I'm at the library with friends.",
    "Your Jio plan expires in 2 days. Recharge now to continue enjoying unlimited calls.",
    "Rs 2,000 credited to your account XX5678 by NEFT from ABC PVT LTD. Avl Bal Rs 12,345.67 - ICICI Bank",
    "Can you send me the notes from today's class?",
    "Your electricity bill of Rs 1,240 for Nov is generated. Due date 20-Dec. Pay via TGSPDCL app or website.",
    "Dear Customer, your credit card statement is ready. Total due Rs 8,450, payment due by 18 Dec. - Axis Bank",
    "Hi, I sent you Rs 300 for the movie tickets on GPay, check once",
    "Your parcel has been delivered. Thank you for shopping with Flipkart.",
]

PHISHING_URLS = [
    "http://139.59.158.120/directing/www.atbonline.com/atb/login.html",
    "http://152.32.164.127/rakuten/jp/d9eec94ab1cf20346f9cd83058240a68/?cmd=_identifier_demarrer_id=2955177393742+_time:sun,mar,28,2021-11:21pm",
    "http://174.138.107.217/onlini/cibc/7388f0b6fe59047f4f388532904f347c/online/index2.html",
    "http://139.59.48.94/banks/cibc/online/index2.html",
    "http://139.59.15.134/online/cibc/efab0ad8ca141ac3eaaf3bdbcb9803e7/ebm-mobile-app/verify.html",
    "http://14.104-168-101-28.cprapid.com/gruppolsp",
    "http://157.230.74.255/banks/atb/business.html",
    "http://1000000000000985698569656.tk/login_to_facebook.html",
    "http://1000000000000006306936325052523.tk/login_to_facebook.html",
    "http://178.128.123.129/online/simplii/b00daf6d67170d6c48df3119766e3f29/ebm-mobile-app/index.html",
    "http://142.11.209.124/cra/finance/desj/index91484101498.php",
    "http://139.59.87.100/online/atb/validation",
    "http://159.89.114.85/banks/atb/confirm.html",
    "http://159.203.41.51/monremboursement/banks/cibc",
    "http://174.139.126.108/ap/signin?openid.pape.max_auth_age=0&openid.return_to=https://www.amazon.co.jp/?ref_=nav_em_hd_re_signin&openid.identity=http://specs.openid.net/auth/2.0/identifier_select&openid.assoc_handle=jpflex&openid.mode=checkid_setup&key=a@b.c&openid.claimed_id=http://specs.openid.net/auth/2.0/identifier_select&openid.ns=http://specs.openid.net/auth/2.0&&ref_=nav_em_hd_clc_signinopenid.ns=http://specs.openid.net/auth/2.0&&ref_=nav_em_hd_clc_signin%7cip",
    "http://10000000000000085685252207.tk/login_to_facebook.html",
    "http://0efbd9f.wcomhost.com/de/banking-postbank/login/privatkunden/de/2883123d7f700e8efdbf/clients",
    "http://139.59.15.134/online/cibc/85e5fd99aed44715827ef0c6ac4f5275",
    "http://10irgdnhb.repuestogas.com/ymvybmquzmlua2vac3vsemvylmnvbq==",
    "http://0f3ab3a.wcomhost.com/nickel-eu/clients/clients",
    "http://0efbd9f.wcomhost.com/de/banking-postbank/login/privatkunden/de/13aacd582370b066955b/clients/pass.php",
    "http://142.93.8.15/banks/tangerine",
    "http://178.128.210.201/cibc/cibc/32e73c11b6a36509ad1868e9cb19353c/ebm-mobile-app/verify.html",
    "http://165.227.198.11/banks/desjardins",
    "http://159.89.161.84/onlina/cibc/4d163ce7f600ef2b62f4ba8db30187ea",
    "http://sbi-kyc-verify-login.xyz/update",
    "http://sbi.co.in@evil-site.top/login",
    "https://paypal.com.secure-login.verify-acc.xyz/signin",
]

GENUINE_URLS = [
    "https://www.onlinesbi.sbi/", "https://retail.onlinesbi.sbi/retail/login.htm",
    "https://www.hdfcbank.com/personal/pay/cards", "https://netbanking.hdfcbank.com/netbanking/",
    "https://www.icicibank.com/", "https://www.axisbank.com/",
    "https://www.amazon.in/gp/your-account/order-history", "https://www.flipkart.com/account/orders",
    "https://paytm.com/recharge", "https://www.phonepe.com/",
    "https://www.incometax.gov.in/iec/foportal/", "https://www.india.gov.in/", "https://uidai.gov.in/",
    "https://www.irctc.co.in/nget/train-search", "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://github.com/pavankumarenti26/scam-sheild", "https://www.wikipedia.org/", "https://mrcet.com/",
    "https://www.instagram.com/", "https://web.whatsapp.com/", "https://mail.google.com/mail/u/0/",
    "https://www.swiggy.com/", "https://www.zomato.com/hyderabad", "https://www.tsrtconline.in/",
    "https://www.myntra.com/", "https://www.bescom.co.in/", "https://tgsouthernpower.org/",
    "https://www.indiapost.gov.in/", "https://www.bookmyshow.com/hyderabad", "https://sbicard.com/",
]

# (file, expected: "scam" | "safe" | "error")
AUDIO_SAMPLES = [
    ("samples/scam_bank_call.mp3", "scam"),
    ("samples/scam_police_call.webm", "scam"),
    # Known limit: the tiny Whisper model can't reliably transcribe Hindi,
    # so this one is reported but not counted.
    ("samples/scam_hindi_call.ogg", "info"),
    ("samples/normal_call.mp3", "safe"),
    ("samples/not_audio.mp3", "error"),
]

# Real human speech from Whisper's own tests (MIT licence), --live only
REAL_SPEECH = [
    ("https://raw.githubusercontent.com/ggerganov/whisper.cpp/master/samples/jfk.wav", "jfk.wav", "safe"),
]


# ------------------------------------------------------------
# How to ask: directly, or through the API
# ------------------------------------------------------------

def make_client(base_url):
    if not base_url:
        from detectors.scam_detector import analyze_text
        from detectors.url_detector import analyze_url
        from detectors.risk_engine import calculate_risk

        def message(text):
            return calculate_risk(scam_language_risk=analyze_text(text)["risk_score"])

        def link(url):
            return calculate_risk(url_risk=analyze_url(url)["risk_score"])

        return message, link, None

    base_url = base_url.rstrip("/")

    def post_json(path, body):
        request = urllib.request.Request(
            base_url + path, data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(request, timeout=180) as response:
            return json.load(response)

    def post_file(name, data):
        boundary = uuid.uuid4().hex
        body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
                f"filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n").encode()
        body += data + f"\r\n--{boundary}--\r\n".encode()
        request = urllib.request.Request(
            base_url + "/analyze-audio", data=body, method="POST",
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
        try:
            with urllib.request.urlopen(request, timeout=300) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            return {"error": error.code, "detail": json.load(error).get("detail")}

    return (lambda text: post_json("/analyze-text", {"text": text})["risk"],
            lambda url: post_json("/analyze-url", {"url": url})["risk"],
            post_file)


def check(label, items, ask, expect):
    passed = 0
    print(f"\n{label}")
    for item in items:
        risk = ask(item)
        level = risk["risk_level"]
        ok = {"risky": level in RISKY, "warned": level != "SAFE", "safe": level == "SAFE"}[expect]
        passed += ok
        if not ok:
            print(f"  MISS {risk['risk_score']:>3} {level:<8} {item[:100]}")
    print(f"  {passed}/{len(items)} passed")
    return passed, len(items)


def main():
    base_url = sys.argv[sys.argv.index("--live") + 1] if "--live" in sys.argv else ""
    message, link, upload = make_client(base_url)
    # (result, share that must pass). Rules can't catch every phishing link,
    # so that group needs 90%; everything else must pass.
    results = [
        (check("Scam SMS -> High or Critical", SCAM_MESSAGES, message, "risky"), 1.0),
        (check("Ambiguous scam SMS -> at least Caution", CAUTION_MESSAGES, message, "warned"), 1.0),
        (check("Genuine messages -> Safe", GENUINE_MESSAGES, message, "safe"), 1.0),
        (check("Phishing links -> at least Caution", PHISHING_URLS, link, "warned"), 0.9),
        (check("Genuine links -> Safe", GENUINE_URLS, link, "safe"), 1.0),
    ]

    if upload:
        print("\nAudio (Whisper on the server)")
        files = [(name, (Path(__file__).parent / name).read_bytes(), want) for name, want in AUDIO_SAMPLES]
        for url, name, want in REAL_SPEECH:
            files.append((name, urllib.request.urlopen(url, timeout=60).read(), want))
        passed = 0
        for name, data, want in files:
            result = upload(Path(name).name, data)
            if want == "info":
                print(f"  info {name}: {result.get('risk', {}).get('risk_level')} "
                      f"[{result.get('language')}] {result.get('transcript', '')[:90]}")
                continue
            if "error" in result:
                ok = want == "error"
                print(f"  {'ok  ' if ok else 'MISS'} {name}: error {result['error']} {result['detail']}")
            else:
                level = result["risk"]["risk_level"]
                ok = (level in RISKY) if want == "scam" else (level == "SAFE") if want == "safe" else False
                print(f"  {'ok  ' if ok else 'MISS'} {name}: {level} {result['risk']['risk_score']} "
                      f"[{result.get('language')}] {result.get('transcript', '')[:90]}")
            passed += ok
        counted = sum(1 for _, _, want in files if want != "info")
        results.append(((passed, counted), 1.0))

    total = sum(p for (p, _), _ in results)
    count = sum(n for (_, n), _ in results)
    ok = all(p >= need * n for (p, n), need in results)
    print(f"\nTOTAL {total}/{count} passed -> {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
