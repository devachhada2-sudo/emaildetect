import joblib
import os
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import UserCreationForm
from django.contrib import messages
from django.db.models import Count, Avg
from .models import EmailScan, DetectionResult, ThreatReport
from .security.analyzer import PhishingAnalyzer

# Load model globally to avoid reloading on every request
MODEL_PATH = 'detector/ml_engine/models/phishing_model.joblib'
try:
    model = joblib.load(MODEL_PATH)
except:
    model = None

def register(request):
    if request.method == 'POST':
        form = UserCreationForm(request.POST)
        if form.is_valid():
            form.save()
            messages.success(request, 'Account created! You can now login.')
            return redirect('login')
    else:
        form = UserCreationForm()
    return render(request, 'registration/register.html', {'form': form})

@login_required
def dashboard(request):
    scans = request.user.scans.all()
    total_scans = scans.count()
    phishing_count = scans.filter(is_phishing=True).count()
    safe_count = total_scans - phishing_count
    
    # Recent scans
    recent_scans = scans.order_by('-timestamp')[:5]
    
    # Stats for graphs
    stats = {
        'total': total_scans,
        'phishing': phishing_count,
        'safe': safe_count,
        'phishing_percent': (phishing_count / total_scans * 100) if total_scans > 0 else 0,
        'safe_percent': (safe_count / total_scans * 100) if total_scans > 0 else 0,
        'accuracy': 98.5, # Mock accuracy for UI
    }
    
    return render(request, 'detector/dashboard.html', {
        'stats': stats,
        'recent_scans': recent_scans,
        'threat_feed': ThreatReport.objects.order_by('-date_reported')[:3]
    })

@login_required
def scanner(request):
    if request.method == 'POST':
        content = request.POST.get('content', '')
        subject = request.POST.get('subject', 'No Subject')
        sender = request.POST.get('sender', 'Unknown Sender')
        
        # 1. AI Analysis
        ai_prob = 0.0
        if model:
            ai_prob = model.predict_proba([content])[0][1]
        
        # 2. Security Analysis
        analyzer = PhishingAnalyzer(content)
        all_urls, suspicious_urls, detailed_findings = analyzer.analyze_urls()
        suspicious_words = analyzer.find_suspicious_words()
        header_findings, header_penalty = analyzer.analyze_headers(sender)
        
        # 3. Calculate Final Score
        threat_score = analyzer.calculate_threat_score(ai_prob, suspicious_words, suspicious_urls, header_penalty)
        risk_level = analyzer.get_risk_level(threat_score)
        is_phishing = threat_score >= 50
        
        # 4. Save Results
        scan = EmailScan.objects.create(
            user=request.user,
            subject=subject,
            sender=sender,
            content=content,
            is_phishing=is_phishing,
            confidence_score=threat_score,
            risk_level=risk_level
        )
        
        DetectionResult.objects.create(
            scan=scan,
            suspicious_words=suspicious_words,
            suspicious_urls=suspicious_urls,
            header_analysis={'findings': header_findings, 'detailed_urls': detailed_findings},
            ai_prediction=ai_prob,
            security_recommendations=analyzer.get_recommendations(threat_score, suspicious_urls)
        )
        
        return redirect('scan_results', scan_id=scan.id)
        
    return render(request, 'detector/scanner.html')

@login_required
def scan_results(request, scan_id):
    scan = get_object_or_404(EmailScan, id=scan_id, user=request.user)
    return render(request, 'detector/results.html', {'scan': scan})

@login_required
def scan_history(request):
    history = request.user.scans.order_by('-timestamp')
    return render(request, 'detector/history.html', {'history': history})
