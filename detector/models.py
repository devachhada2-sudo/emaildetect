from django.db import models
from django.contrib.auth.models import User

class EmailScan(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='scans')
    subject = models.CharField(max_length=255)
    sender = models.CharField(max_length=255)
    content = models.TextField()
    timestamp = models.DateTimeField(auto_now_add=True)
    is_phishing = models.BooleanField(default=False)
    confidence_score = models.FloatField(default=0.0)
    risk_level = models.CharField(max_length=20, choices=[
        ('SAFE', 'Safe'),
        ('LOW', 'Low Risk'),
        ('MEDIUM', 'Medium Risk'),
        ('HIGH', 'High Risk'),
    ], default='SAFE')

    def __str__(self):
        return f"{self.sender} - {self.subject} ({self.risk_level})"

class DetectionResult(models.Model):
    scan = models.OneToOneField(EmailScan, on_delete=models.CASCADE, related_name='result')
    suspicious_words = models.JSONField(default=list)
    suspicious_urls = models.JSONField(default=list)
    header_analysis = models.JSONField(default=dict)
    security_recommendations = models.JSONField(default=list)
    ai_prediction = models.FloatField()  # Raw probability

class ThreatReport(models.Model):
    title = models.CharField(max_length=255)
    description = models.TextField()
    date_reported = models.DateTimeField(auto_now_add=True)
    severity = models.CharField(max_length=20)

    def __str__(self):
        return self.title

class DatasetInfo(models.Model):
    name = models.CharField(max_length=100)
    total_samples = models.IntegerField()
    last_trained = models.DateTimeField(auto_now=True)
    accuracy = models.FloatField()
    model_path = models.CharField(max_length=255)
