# ScamShield

AI-powered personal fraud guardian for analysing suspicious SMS, email, and WhatsApp messages.

## Features

- **Landing Page & Authentication**: Email + password registration/login, CSRF protection, HttpOnly session cookies, login rate limiting, and time-limited password reset links.
- **Multi-Layer Detection Engine**:
  - **ML Classifier**: TF-IDF + Logistic Regression / MultinomialNB / Calibrated Linear SVM comparison (`ml/train.py`, `ml/evaluate.py`).
  - **Rule Indicator Engine**: Detects urgency, threats, credential requests, financial lures, and link prompts with plain-English explanations.
  - **Static URL Analyzer**: Inspects extracted links without opening them (HTTPS, IP hostnames, shorteners, lookalike indicators).
  - **Risk Engine**: Combines signals into a `0–100` risk score (`Low`, `Medium`, `High`, `Critical`) while keeping model confidence separate.
- **Protected Workspace**: Dynamic overview dashboard, message scanner, detailed 7-section results page (simple + expandable technical explanations), downloadable PDF reports, searchable scan history, threat insights, feedback reporting, and account privacy settings.

## Project Structure

- `frontend/` — HTML templates, dark-navy CSS, and client-side JavaScript
- `backend/` — Flask app factory (`app.py`), route blueprints (`routes/`), detection & PDF services (`services/`), and SQLite models (`database/`)
- `ml/` — Labelled dataset (`dataset/`), training & evaluation scripts (`train.py`, `evaluate.py`), and saved model artifacts (`saved_models/`)
- `tests/` — Unit and end-to-end tests

## Setup & Run

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Train and evaluate the ML model (already trained in `ml/saved_models/`):

```powershell
python -m ml.train
python -m ml.evaluate
```

Run the Flask server:

```powershell
python -m backend.app
```

Open `http://127.0.0.1:5000` in your browser.

## Run Tests

```powershell
python -m unittest discover -s tests -v
```
