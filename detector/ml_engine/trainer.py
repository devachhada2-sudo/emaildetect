import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.metrics import accuracy_score, classification_report
import os

def train_model():
    # Load dataset
    data_path = 'data/phishing_emails.csv'
    if not os.path.exists(data_path):
        from .generate_data import generate_synthetic_data
        generate_synthetic_data()
    
    df = pd.read_csv(data_path)
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(df['text'], df['label'], test_size=0.2, random_state=42)
    
    # Create pipeline: TF-IDF + Random Forest
    pipeline = Pipeline([
        ('tfidf', TfidfVectorizer(stop_words='english', max_features=5000)),
        ('clf', RandomForestClassifier(n_estimators=100, random_state=42))
    ])
    
    # Train
    print("Training model...")
    pipeline.fit(X_train, y_train)
    
    # Evaluate
    y_pred = pipeline.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    print(f"Model Accuracy: {accuracy:.4f}")
    print(classification_report(y_test, y_pred))
    
    # Save model
    os.makedirs('detector/ml_engine/models', exist_ok=True)
    model_path = 'detector/ml_engine/models/phishing_model.joblib'
    joblib.dump(pipeline, model_path)
    print(f"Model saved to {model_path}")
    
    return accuracy

if __name__ == "__main__":
    train_model()
