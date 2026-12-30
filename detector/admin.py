from django.contrib import admin
from .models import EmailScan, DetectionResult, ThreatReport, DatasetInfo

@admin.register(EmailScan)
class EmailScanAdmin(admin.ModelAdmin):
    list_display = ('sender', 'subject', 'risk_level', 'confidence_score', 'timestamp')
    list_filter = ('risk_level', 'is_phishing')
    search_fields = ('sender', 'subject', 'content')

@admin.register(DetectionResult)
class DetectionResultAdmin(admin.ModelAdmin):
    list_display = ('scan', 'ai_prediction')

@admin.register(ThreatReport)
class ThreatReportAdmin(admin.ModelAdmin):
    list_display = ('title', 'severity', 'date_reported')

@admin.register(DatasetInfo)
class DatasetInfoAdmin(admin.ModelAdmin):
    list_display = ('name', 'total_samples', 'accuracy', 'last_trained')
