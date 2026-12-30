import os
import django

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'core.settings')
django.setup()

from detector.models import ThreatReport

def seed_data():
    threats = [
        {"title": "Global PayPal Phishing Campaign", "description": "Large scale phishing campaign targeting PayPal users with fake 'Account Locked' emails.", "severity": "HIGH"},
        {"title": "New Ransomware Variant: DarkShield", "description": "A new ransomware variant is spreading via email attachments masquerading as invoices.", "severity": "CRITICAL"},
        {"title": "Office 365 Credential Harvesting", "description": "Microsoft 365 users are being targeted with fake login pages.", "severity": "MEDIUM"}
    ]
    for t in threats:
        ThreatReport.objects.get_or_create(title=t['title'], defaults={'description': t['description'], 'severity': t['severity']})
    print("Seed data created.")

if __name__ == "__main__":
    seed_data()
