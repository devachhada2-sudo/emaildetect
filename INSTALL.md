# AI Powered Phishing Email Detection System - Installation Guide

## Prerequisites
- Python 3.12+ (Tested on 3.14.6)
- Virtual Environment (Optional but recommended)

## Setup Instructions

1.  **Extract/Clone Project**
    ```bash
    cd emaildetect
    ```

2.  **Setup Virtual Environment**
    ```bash
    python -m venv .venv
    source .venv/bin/activate  # On Windows: .venv\Scripts\activate
    ```

3.  **Install Dependencies**
    ```bash
    pip install -r requirements.txt
    ```

4.  **Train AI Model**
    Run the trainer to generate the `.joblib` model file.
    ```bash
    python detector/ml_engine/trainer.py
    ```

5.  **Database Setup**
    ```bash
    python manage.py makemigrations detector
    python manage.py migrate
    python seed_threats.py
    ```

6.  **Create Admin User**
    ```bash
    python manage.py createsuperuser
    ```

7.  **Run Development Server**
    ```bash
    python manage.py runserver
    ```

## Usage
- Access the web app at `http://127.0.0.1:8000/`
- Register a new account or use the admin credentials.
- Paste email content into the **Email Scanner** to detect phishing attempts.
- View detailed reports with **Threat Scores** and **Security Recommendations**.

## Project Features
- **AI Engine**: TF-IDF + Random Forest classification.
- **Security Analyzer**: URL reputation and suspicious keyword detection.
- **Modern UI**: Full Dark Mode, Glassmorphism, and Chart.js visualizations.
- **History**: Permanent storage of all scans for auditing.
