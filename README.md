\# ScamShield — Scam \& Phishing Analysis



ScamShield is a cybersecurity web application prototype that analyzes suspicious URLs, messages, caller indicators, and audio for potential scam-related signals.



\## Features

\- URL analysis

\- Scam message analysis, covering bank/KYC, OTP, electricity bill, parcel, lottery, loan, task-based job, investment and crypto, "digital arrest" (fake police/CBI/customs), e-challan, reward-point APK, wrong UPI transfer, QR code "to receive", AnyDesk/screen-sharing and PM Kisan scams, in English and in Hindi or Telugu typed in English letters

\- Caller indicator analysis

\- Audio transcription using Whisper (the tiny model through faster-whisper, so it fits Render's 512 MB free plan; other languages are translated to English before checking)

\- Basic audio anomaly indicators (RMS energy and spectral centroid, computed with NumPy)

\- Risk scoring and recommendations

\- FastAPI backend and web frontend

\- Docker containerization

\- Deployment on Render



\## Tech Stack

\- Python 3.11

\- FastAPI and Uvicorn

\- SQLite

\- OpenAI Whisper (via faster-whisper / CTranslate2)

\- NumPy

\- FFmpeg (through PyAV)

\- Docker

\- Render



\## Run with Docker



Build the image:



&#x20;   docker build -t scamshield:latest .



Run the application:



&#x20;   docker run --rm -p 10000:10000 -e SCAMSHIELD\_DB\_PATH=/tmp/scamshield.db scamshield:latest



Open http://localhost:10000 for the application and http://localhost:10000/docs for the API documentation.



\## Security Notes

\- This is a learning and portfolio prototype, not a guarantee that a URL, message, caller, or audio file is safe or malicious.

\- Audio anomaly checks are heuristic indicators, not definitive AI voice or deepfake detection.

\- Accounts are stored on the server. Passwords are saved only as salted PBKDF2-SHA256 hashes, sessions use random tokens in HttpOnly cookies, and repeated failed log-ins are blocked for 15 minutes.

\- Set the `DATABASE_URL` environment variable to a Postgres database (for example a free Neon database) so accounts survive restarts. Without it, accounts are kept in a local SQLite file, which Render's free plan erases whenever the app restarts or sleeps.

\- Threat-history access and deletion are disabled until authentication and authorization are configured.

\- Log-in is currently switched off: the app opens straight to the dashboard as a guest. To turn it back on, set `SCAMSHIELD_LOGIN_REQUIRED` to `true` in `frontend/config.js`.

\- On the free Render plan only the first 60 seconds of a recording are transcribed, to keep the server responsive (`SCAMSHIELD_MAX_AUDIO_SECONDS` changes this).



\## Testing

`python tests/real_examples.py` checks the detectors against real examples: scam SMS published by Indian banks, PIB Fact Check and fraud-awareness sites, genuine bank/shop/college messages, reported phishing links from the public Phishing.Database project, and genuine Indian websites. Add `--live https://scam-sheild-i9fz.onrender.com` to run the same checks, plus audio uploads, against a running server.

Latest results (December 2026):

\- Scam SMS: 84/84 High or Critical, across 15+ scam types; the one ambiguous refund message is Caution

\- Genuine messages: 69/69 Safe, including look-alikes of each scam type (real e-challans from parivahan.gov.in, bank bill reminders, delivery OTPs, IPO allotments, friends chatting in Hinglish and Telugu)

\- Messages written after the rules, checked once before any fixes: 28 of 36 scams caught and 25 of 30 genuine messages Safe. The misses were then fixed and added to the tests. Expect a similar share of brand-new wording to slip through.

\- Phishing links: 283/300 warned in a random sample (189 High or Critical); genuine sites: 30/30 Safe

\- Audio on Render: real English speech is transcribed accurately (Whisper's JFK sample, a 3-minute lecture trimmed to 60 seconds); English scam calls are Critical; a normal call is Safe



\## Known Limitations

\- Rules are keyword and pattern based, so new scam wording can slip through and some unusual genuine messages may get a warning. On messages it had never seen, it caught about 4 in 5 scams on the first try.

\- Hindi, Telugu and other Indian-language speech is not transcribed reliably: the tiny Whisper model that fits the free 512 MB plan is weak at these languages. A larger model needs a bigger server.

\- The free Render plan sleeps after 15 minutes without visitors; the first visit after that takes about a minute.



\## Author

Pavan Kumar Enti



GitHub: https://github.com/pavankumarenti26/scam-sheild



LinkedIn: https://www.linkedin.com/in/pavan-kumar-enti-309830366/

