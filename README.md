# ScamShield — AI Personal Fraud Guardian

**ScamShield** is a full-stack web application that analyses suspicious SMS, email, and WhatsApp messages using Machine Learning, rule-based indicators, and static URL checks to explain potential scams and provide actionable safety steps.

---

## Live Links

- **Frontend (Vercel):** https://scam-risk-detection.vercel.app
- **Backend (Render):** https://scamriskdetection-folder.onrender.com
- **Health Check:** https://scamriskdetection-folder.onrender.com/health

*(Note: On Render's free tier, the first request after inactivity may take ~30–50 seconds to wake up.)*

---

## Architecture

```mermaid
flowchart LR
    User["User Browser"] --> Vercel["Vercel (vercel.json Rewrite Proxy)"]
    Vercel --> Render["Render (Gunicorn + Flask Backend)"]
    Render --> Detection["Detection Pipeline<br/>(ML Engine + Rule Engine + URL Analyzer + Risk Engine)"]
    Render --> DB["SQLite / PostgreSQL<br/>(Users, Scan History, Feedback)"]
```

- **Frontend & Proxy (`vercel.json`, `.vercelignore`, `robots.txt`):** Vercel serves the public domain (`https://scam-risk-detection.vercel.app`) and rewrites all requests to the Render backend without exposing backend source files.
- **Backend (`app.py`, `render.yaml`, `backend/`):** Flask + Gunicorn serves the UI templates (`frontend/`), authentication, PDF report export, and `/api/scan`.
- **Detection Pipeline (`backend/services/`, `ml/`):** Combines TF-IDF + `LinearSVM` (`ml/saved_models/scam_detector.joblib`), phishing phrase rules, and static URL inspection into a `0–100` risk score with simple and technical explanations.

---

## How to Run Locally

### 1. Setup Virtual Environment & Dependencies
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Train & Evaluate the ML Model *(optional, pre-trained model is included)*
```powershell
python -m ml.train
python -m ml.evaluate
```

### 3. Start the Application
```powershell
python -m backend.app
```
Open `http://127.0.0.1:5000` in your browser.

### 4. Run Tests
```powershell
python -m unittest discover -s tests -v
```
