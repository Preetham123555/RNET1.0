# ml_model.py

import joblib

model = joblib.load("rakshanet_model.pkl")
vectorizer = joblib.load("rakshanet_vectorizer.pkl")

print("ML Model Loaded")

def ml_url_scan(url):
    X = vectorizer.transform([url])

    probs = model.predict_proba(X)[0]

    return {
        "safe_probability": float(probs[0]),
        "malicious_probability": float(probs[1])
    }