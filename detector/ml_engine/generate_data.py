import pandas as pd
import numpy as np
import os

def generate_synthetic_data():
    phishing_emails = [
        "Urgent: Your account is locked. Click here to verify.",
        "Win a $1000 Amazon gift card! Claim now.",
        "Update your payment information immediately.",
        "PayPal: Suspicious activity detected on your account.",
        "Your Netflix subscription has expired. Renew today.",
        "Congratulations! You've been selected for a prize.",
        "Important security update for your bank account.",
        "Your package is waiting for delivery. Pay fee now.",
        "Verify your Apple ID to avoid suspension.",
        "Last chance to claim your rewards points!"
    ] * 50

    safe_emails = [
        "Meeting scheduled for tomorrow at 10 AM.",
        "Project update: We've reached Phase 2.",
        "Dinner plans for this weekend?",
        "Invoice for your recent purchase from Office Depot.",
        "Weekly newsletter: Tech trends to watch.",
        "Can you review the attached document?",
        "Happy Birthday! Hope you have a great day.",
        "Flight confirmation: Your trip to New York.",
        "Welcome to the team! Here's your onboarding guide.",
        "The report for the Q3 results is ready."
    ] * 50

    data = pd.DataFrame({
        'text': phishing_emails + safe_emails,
        'label': [1] * len(phishing_emails) + [0] * len(safe_emails)
    })
    
    os.makedirs('data', exist_ok=True)
    data.to_csv('data/phishing_emails.csv', index=False)
    print("Synthetic dataset created at data/phishing_emails.csv")

if __name__ == "__main__":
    generate_synthetic_data()
