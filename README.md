\# ScamShield — Scam \& Phishing Analysis



ScamShield is a cybersecurity web application prototype that analyzes suspicious URLs, messages, caller indicators, and audio for potential scam-related signals.



\## Features

\- URL analysis

\- Scam message analysis

\- Caller indicator analysis

\- Audio transcription using Whisper

\- Basic audio anomaly indicators using librosa

\- Risk scoring and recommendations

\- FastAPI backend and web frontend

\- Docker containerization

\- Deployment on Render



\## Tech Stack

\- Python 3.11

\- FastAPI and Uvicorn

\- SQLite

\- OpenAI Whisper

\- librosa, NumPy, SciPy

\- FFmpeg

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



\## Author

Pavan Kumar Enti



GitHub: https://github.com/pavankumarenti26/scam-sheild



LinkedIn: https://www.linkedin.com/in/pavan-kumar-enti-309830366/

