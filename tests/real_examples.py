"""
Real-example tests for ScamShield.

Run the detectors directly:
    python tests/real_examples.py

Run the same checks against a running server (local or Render):
    python tests/real_examples.py --live https://scam-sheild-i9fz.onrender.com

Sources of the examples:
- Scam SMS: examples published by Indian banks, PIB Fact Check reports,
  police and fraud-awareness sites (scamdekho.in, razorpay.com,
  tradebrains.in, moneylife.in, telanganatoday.com, paytm.com, oneindia.com),
  plus one message a user received. Newer types: digital arrest, task jobs,
  investment groups, e-challan, reward-point APKs, wrong UPI transfer,
  QR code "to receive", AnyDesk, PM Kisan, and Hindi / Telugu typed in
  English letters.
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

    # --- More scam types (added Dec 2026) ---
    # Fake police / CBI / customs ('digital arrest')
    'This is Mumbai Police Cyber Cell. A parcel in your name with drugs and fake passports was seized by customs. You are under digital arrest. Stay on the video call and do not tell anyone.',
    'CBI officer here. Your Aadhaar is linked to a money laundering case. Transfer your savings to the RBI supervision account for verification or an arrest warrant will be issued.',
    'FedEx: Your parcel to Taiwan contains illegal items and 5 passports. Press 1 to talk to customs officer, else police case will be filed.',
    # Task-based part-time jobs
    'Are you interested in a part-time work-from-home opportunity? Earn ₹500–₹5,000 daily by liking YouTube videos.',
    'Want to work from home and earn daily? Tasks take 1 hour. Payments via UPI. Start now',
    'Part-time job alert! Earn ₹1,500/day by filling surveys. Limited seats: workfast-india.link',
    'Hello, we are hiring. Get ₹150 per like on YouTube videos. Contact us on Telegram @hr_priya',
    # Investment and trading groups
    'Invest ₹10,000 now and get ₹1 lakh back in just one month – guaranteed!',
    'Welcome to VIP Stock Club. Get exclusive IPO allotment and 30% monthly returns. Download our trading app now.',
    'Double your money in just 10 days with our crypto trading plan. Guaranteed profit.',
    # Fake traffic e-challan
    'Unpaid challan for overspeeding Rs 500. Pay immediately to avoid court case: echallan-parivahan.xyz/pay',
    'Your vehicle TS09AB1234 has a pending e-challan of Rs.1000. Pay now: bit.ly/3xYzq',
    # Reward points and APK files
    'Dear Value Customer, Your SBI NetBanking Reward Points (Rs 9980.00) will expire today! Now Redeem through SBI REWARD App. Install & claim your reward by cash deposit in your account. Thankyou Team-SBI.',
    'Hi User Your -S.B.I YONO MC R’ewards Point E’xpire Rs.7854 today P’lease C’onvert to cash click link https://bitly.ws/3e5Cd',
    'Dear Customer Account- Yono SBI net banking Reward point INR Rs.9895 will be Today expiry... click Link -nct.short.gv/Me',
    # Electricity bill (texts as published)
    'Dear customer Your Electricity power will be disconnected. Tonight at 9.30 pm from electricity office. because your previous month bill was not update. Please immediately contact with. Our electricity officer 9876543210 Thank you.',
    'Dear customer ur Electricity power will be disconnected. Tonight at 9:30 from electricity officer. Ur previous month bill was not update. Please immediately contact with electricity officer +91 98480 12345. Thanks.',
    # PAN / KYC (text as published)
    'DEAR USER, Your A/C will be blocked today. update PANCARD for KYC. verify your account login with NetBanking kyc Click here http://surl.li/fdepy',
    # Wrong UPI transfer, QR code to 'receive', remote-control app
    'Hi! I accidentally sent ₹5,000 to your number via UPI. Please accept the request I just sent, I need the refund urgently',
    'I am sending ₹2,000 advance for the sofa. Please scan this QR code to receive the payment.',
    'I am army officer, I will buy your bike. Scan this QR code to receive advance payment.',
    'To get your refund, download AnyDesk and share the 9 digit code with our executive.',
    # Government scheme
    'PM Kisan: Your 18th installment of Rs 2000 is pending. Update your Aadhaar KYC here: pmkisan-update.in',
    # Hindi typed in English (Hinglish)
    'Aapka SBI account aaj block ho jayega. Turant KYC update karein: sbi-kyc.in',
    'Main bank se bol raha hoon, aapka ATM card block ho gaya hai. OTP bata do turant.',
    'Mummy mera phone kharab ho gaya, ye mera naya number hai. 5000 bhej do urgent, papa ko mat batana',
    'Aapki bijli aaj raat 9:30 baje kaat di jayegi. Turant bijli officer 9812345678 se sampark karein.',
    'Badhai ho! Aapne KBC lottery mein 25 lakh jeete hain. Claim karne ke liye 9876543210 par WhatsApp karein.',
    'Ghar baithe roz kamaye ₹3000. Sirf YouTube videos like karne hain. WhatsApp karein 9876501234.',
    # Telugu typed in English
    'Mee SBI account ee roju block avthundi. Ventane KYC update cheyyandi: sbi-update.in',
    'Nenu bank nundi matladutunna, mee card block ayyindi. OTP cheppandi.',
    # Checked after the rules were written (first pass: 28 of 36 caught, then rules fixed)
    'Sir I am calling from Delhi crime branch. Your SIM card is used in illegal activities, FIR registered. Do not disconnect the call.',
    'TRAI notice: your mobile number will be blocked in 2 hours due to illegal use. Press 9 to speak to an officer.',
    'Earn Rs 800 per day by giving 5 star reviews to hotels on Google Maps. DM on telegram to start.',
    'Join our WhatsApp group for daily stock tips. Members are earning 200% returns every month.',
    'Your FASTag KYC is pending. Update immediately or your FASTag will be deactivated: fastag-kyc.online',
    'Congrats! Your mobile number won a Toyota car in Jio lucky draw. Pay Rs 12,500 registration fee to claim.',
    'Dear customer, your HDFC credit card reward points worth Rs 7,250 expire tonight. Redeem now: hdfc-rewardz.in',
    'Bhai mera UPI kaam nahi kar raha, 2000 paise bhejo jaldi, kal de dunga. Ye mera naya number hai',
    'Aapka bijli bill pending hai, aaj raat connection kaat diya jayega. Is number par call karein 9123456789',
    'Install the SBI KYC.apk file to avoid account suspension.',
    'Hello madam, I sent you 3000 rupees by mistake on PhonePe. Please return it to this number, very urgent.',
    'You have a refund of Rs 4,500 from income tax. Click here to claim: incometax-refund.co.in',
    'Mee current bill pending undi, ee rathri connection cut avthundi. Ventane 9876512345 ki call cheyyandi.',
    'Customs department: your parcel is held, pay customs duty of Rs 3,200 to release it: indiapost-help.xyz',
    'This is from Income Tax department. A notice is issued against your PAN for tax evasion. Call 9988776655 immediately to avoid arrest.',
    'Your Aadhaar has been used to open a bank account for illegal transactions. Mumbai police will arrest you today unless you cooperate on Skype.',
    'Amazon is hiring part-time reviewers. Earn Rs 2000-8000 daily from your phone. No experience needed. Reply YES.',
    'Exclusive: get pre-IPO shares at 50% discount. Our members made 3x profit last month. Join now: t.me/ipo_vip_club',
    'Your Paytm wallet will be suspended within 12 hours. Complete KYC now by calling our executive 9012345678.',
    'Congratulations, your number is selected for a free iPhone 15. Pay only Rs 499 delivery charges: free-iphone-offer.site',
    'Dear customer, your loan of Rs 3,00,000 is approved without documents. Pay processing fee Rs 1,999 to get the amount today.',
    'Hello, I am Major Sharma from Indian Army. I want to rent your flat. I will send the deposit, please scan the QR code I send to receive it.',
    'Beta mera accident ho gaya hai, hospital mein hoon. Jaldi 10000 bhejo is number par, ghar pe kisi ko mat batana',
    'Aapka Jio number 24 ghante mein band ho jayega. KYC ke liye turant 9876543211 par call karein.',
    'Your Indane gas connection will be stopped today due to pending KYC. Update here: indane-kyc.co.in',
    'SBI: Dear customer, your YONO account is blocked. Please update PAN immediately: sbi-yono-pan.com',
    'Dear user, your DigiLocker account will be closed today. Verify your Aadhaar now: digilocker-verify.online',
    "Hi, I'm HR from Flipkart. We have a work from home job paying 25,000 per month. Pay Rs 1500 registration fee to confirm your seat.",
    'Your electricity meter is not updated. Your power will be cut in 1 hour. Download the Bijli Update app from this link to avoid disconnection.',
    'URGENT: Narcotics department found drugs in a courier booked on your Aadhaar. Join the video call with the officer now or face arrest.',
    'Get 5% daily profit on your crypto. Minimum deposit 10,000 USDT. Withdraw anytime. Join: bit.ly/cryptoprofit',
    'Dear customer, your credit card has been charged Rs 45,000 for an international transaction. If not you, share the OTP to cancel.',
    "Hello sir, your son has been arrested by police. Send 50,000 immediately for bail or he will go to jail. Don't tell anyone.",
    'Your BSNL SIM KYC is suspended. Please call 9876501122 within 24 hrs or your SIM will be blocked.',
    'Aapka loan approve ho gaya hai, 2 lakh tak. Processing fee 999 bhejo aur paisa turant account mein.',
    'Mee PhonePe account lo cashback 5000 vachindi. Claim cheyyadaniki ee link open cheyyandi: phonepe-cashback.in',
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

    # --- Genuine look-alikes (added Dec 2026) ---
    'Your vehicle TS09AB1234 has an e-challan of Rs 1000 for overspeeding. Pay at echallan.parivahan.gov.in or nearest traffic police station.',
    'Your SBI Reward Points 1,250 will expire on 31-Mar-27. Redeem at rewardz.sbi - SBI Card',
    'Zerodha: Your IPO application for XYZ Ltd has been allotted 1 lot. Shares will be credited to your demat by 12 Dec.',
    'Your SIP of Rs 5,000 in Axis Bluechip Fund has been processed. Units will be allotted at NAV of 08-Dec. - Axis MF',
    'Interview scheduled for Software Intern at Infosys on 12 Dec, 10 AM. Join via the link sent to your email. - Naukri',
    'Congratulations! You have been shortlisted for the TCS NQT interview on 15 Dec. Details on your registered email.',
    'Hi, I accidentally sent the wrong file, please ignore it',
    'Power supply will be interrupted in your area on 10 Dec from 10 AM to 2 PM due to maintenance work. - TGSPDCL',
    'Power supply will be cut in your area tomorrow 10am-1pm due to scheduled maintenance. - TGSPDCL',
    'Your Paytm KYC is complete. Thank you.',
    'Your Amazon refund of Rs 499 has been processed to your original payment method.',
    'Download the official DigiLocker app from Play Store to get your marksheet.',
    "Can you share your screen in the meet? I can't see the slides.",
    'Join our WhatsApp group for class updates: chat.whatsapp.com/abc123',
    'PM Kisan: Rs 2000 of the 18th installment has been credited to your bank account.',
    'Your OTP for PM Kisan registration is 482913. Do not share it with anyone.',
    # Friends and family in Hinglish / Telugu
    'Hey bro, 500 bhej do na, kal wapas kar dunga',
    'Bhai aaj raat 9:30 baje match hai, aa jana',
    'Kal college aa raha hai kya? Exam ka timetable aa gaya',
    'Mummy main late aaunga, library mein hoon',
    'Ra, notes pampu, repu exam undi',
    'Amma, nenu late ga vastha, library lo unna',
    'Your Zomato refund of Rs 250 for order #1234 will be credited in 5-7 days.',
    'Rs 10,000 added to your Zerodha trading account via UPI.',
    'Mail me at pavan@gmail.com when you are free',
    # Checked after the rules were written (first pass: 25 of 30 Safe, then rules fixed)
    'Reminder: your HDFC credit card bill of Rs 12,340 is due on 15 Dec. Pay via NetBanking or the HDFC app. Ignore if already paid.',
    'Your FASTag has been recharged with Rs 500. Balance Rs 820. - ICICI Bank',
    'Hi beta, papa ne 2000 bheje hain GPay pe, check kar lo',
    'Team, standup moved to 10:30 today. Join on the usual Meet link.',
    'Your Ola ride receipt: Rs 245 paid via UPI. Thanks for riding with us.',
    'Dear customer, your new debit card has been dispatched and will reach you in 5-7 working days. - SBI',
    'Your appointment with Dr Rao is confirmed for 10 Dec at 4 PM. - Apollo Clinic',
    'Exam fee of Rs 1,500 should be paid by 20 Dec in the college office. - MRCET Exam Branch',
    'Machi, tonight dinner at my place? Bring the charger also',
    'Your Airtel bill of Rs 499 is generated. Pay by 22 Dec to avoid late fee.',
    'Your account has been credited with Rs 25,000 salary for November. - Axis Bank',
    'Thanks for your order! Your OTP for delivery is 4821, share it with the delivery partner only at the door.',
    'Your Indane LPG refill booking is confirmed. Booking ref 123456. Delivery in 2-3 days.',
    'Dear customer, your Jio number will be recharged automatically on 12 Dec as per your autopay setting.',
    "Hey, I'm sending the project report now, check your email in 10 mins.",
    'Payment of Rs 1,999 received for your Coursera subscription. Thank you!',
    'Dad, I reached the hostel safely. Will call you at night.',
    'Your PAN-Aadhaar link status: Linked. - Income Tax Department',
    'Arey, notes ivvu ra, repu exam undi. Library lo kaluddam',
    'Hi Pavan, your interview with Deloitte is confirmed for Monday 11 AM at Hitec City office. Carry your ID.',
    'Your HDFC Bank FD of Rs 50,000 matures on 20 Dec. It will be auto-renewed for 1 year.',
    'Electricity bill paid successfully. Amount Rs 1,240. Txn ID T2612081234. - TGSPDCL',
    "Your DigiLocker account was accessed from a new device. If this wasn't you, change your PIN in the app.",
    'Hi, the HR team at Flipkart has shared your offer letter on email. Please sign and return by 15 Dec.',
    'TGSPDCL: Meter reading for Dec has been taken. Units 145. Bill will be generated shortly.',
    "Bro, crypto is crashing today, glad I didn't invest lol",
    "Your credit card was charged Rs 649 at Domino's on 08-Dec. Not you? Call 1860 500 1290 - Axis Bank",
    'Amma, nenu 2000 pampanu GPay lo, check chesko',
    'Loan EMI of Rs 8,450 for your home loan will be debited on 5 Jan. Keep sufficient balance. - SBI',
    'Your Myntra order will arrive today. Delivery OTP 5523 — share only with the delivery agent.',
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
