import re
from urllib.parse import urlparse

class PhishingAnalyzer:
    def __init__(self, content):
        self.content = content
        self.suspicious_keywords = [
            'urgent', 'verify', 'account', 'security', 'suspended', 'locked', 
            'banking', 'password', 'login', 'click here', 'immediate', 
            'action required', 'unauthorized', 'official', 'winner', 'prize'
        ]

    def analyze_urls(self):
        urls = re.findall(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\(\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+', self.content)
        suspicious_urls = []
        detailed_findings = []

        for url in urls:
            domain = urlparse(url).netloc.lower()
            finding = {"url": url, "flags": []}
            
            # 1. IP Address Detection
            if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', domain):
                finding["flags"].append("Direct IP address used (common in phishing)")
                suspicious_urls.append(url)

            # 2. Homograph Analysis (Punycode check)
            if domain.startswith('xn--'):
                finding["flags"].append("Punycode detected (possible homograph attack)")
                suspicious_urls.append(url)

            # 3. Brand Spoofing Check
            brands = ['paypal', 'google', 'microsoft', 'apple', 'amazon', 'netflix', 'facebook']
            for brand in brands:
                # Check for "paypal-support" or "secure-paypal"
                if brand in domain and domain != f"{brand}.com" and domain != f"www.{brand}.com":
                    finding["flags"].append(f"Suspicious use of '{brand}' brand in domain")
                    if url not in suspicious_urls: suspicious_urls.append(url)

            # 4. Long URL check
            if len(url) > 75:
                finding["flags"].append("Excessively long URL (often hides malicious destination)")

            # 5. Entropy check (High entropy = likely random/DGA domain)
            if self._calculate_entropy(domain) > 4.5:
                finding["flags"].append("High entropy domain detected (likely machine-generated)")
                if url not in suspicious_urls: suspicious_urls.append(url)

            if finding["flags"]:
                detailed_findings.append(finding)

        return urls, suspicious_urls, detailed_findings

    def _calculate_entropy(self, text):
        import math
        if not text: return 0
        probs = [float(text.count(c)) / len(text) for c in dict.fromkeys(list(text))]
        return - sum([p * math.log(p) / math.log(2.0) for p in probs])

    def find_suspicious_words(self):
        # Expanded keywords
        self.suspicious_keywords += [
            'confirm your identity', 'security alert', 'unusual activity', 
            'validate', 'billing issue', 'limited access', 'click below',
            'reactivate', 'claim now', 'free gift', 'lottery'
        ]
        found = []
        for word in self.suspicious_keywords:
            if re.search(r'\b' + re.escape(word) + r'\b', self.content.lower()):
                found.append(word)
        return found

    def analyze_headers(self, sender_email):
        """Simulates SPF/DKIM/DMARC checks based on sender patterns."""
        score_penalty = 0
        findings = []
        
        # Simple spoofing check: check if sender name matches email domain
        # e.g., "PayPal Support <security@gmail.com>"
        domain = sender_email.split('@')[-1].lower() if '@' in sender_email else ''
        
        free_email_providers = ['gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com']
        if domain in free_email_providers and any(brand in sender_email.lower() for brand in ['paypal', 'bank', 'support']):
            findings.append("Official brand name using a free email provider (High Risk)")
            score_penalty += 30
            
        return findings, score_penalty

    def calculate_threat_score(self, ai_confidence, suspicious_words, suspicious_urls, header_penalty=0):
        # Base score from AI
        score = ai_confidence * 50  # AI contributes up to 50 points
        
        # Word analysis (up to 20 points)
        word_penalty = min(len(suspicious_words) * 4, 20)
        score += word_penalty
        
        # URL analysis (up to 30 points)
        url_penalty = min(len(suspicious_urls) * 15, 30)
        score += url_penalty
        
        # Add header penalty
        score += header_penalty
        
        return min(round(score, 2), 100)

    def get_risk_level(self, score):
        if score < 30:
            return 'SAFE'
        elif score < 50:
            return 'LOW'
        elif score < 75:
            return 'MEDIUM'
        else:
            return 'HIGH'

    def get_recommendations(self, score, suspicious_urls):
        recommendations = [
            "Always check the sender's actual email address, not just the display name.",
            "Enable Two-Factor Authentication (2FA) on all your sensitive accounts."
        ]
        if score > 50:
            recommendations.append("Do not click any links or download attachments from this email.")
            recommendations.append("Report this email as phishing to your IT department or email provider.")
        if suspicious_urls:
            recommendations.append("The email contains links to unfamiliar or suspicious domains. Avoid them.")
        return recommendations
