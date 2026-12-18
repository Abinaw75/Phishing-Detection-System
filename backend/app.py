import os
import joblib
import numpy as np
from flask import Flask, jsonify, request
from flask_cors import CORS
from feature_extractor import extract_features
from db import (
    init_indexes,
    check_url_lists,
    get_cached_scan,
    save_cached_scan,
    save_feedback,
    get_stats,
)

app = Flask(__name__)
CORS(app)

MODEL_PATH = os.path.join(os.path.dirname(__file__), "model.joblib")
model = joblib.load(MODEL_PATH)

init_indexes()


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


@app.route("/api/stats", methods=["GET"])
def stats():
    return jsonify(get_stats())


@app.route("/api/scan", methods=["POST"])
def scan_url():
    data = request.get_json(silent=True) or {}
    raw_url = (data.get("url") or "").strip()

    if not raw_url:
        return jsonify({"error": "Please provide a URL."}), 400

    extracted = extract_features(raw_url)
    normalized_url = extracted["normalized_url"]

    # 1. Check custom allowlist / blocklist
    list_status = check_url_lists(normalized_url)
    if list_status == "allow":
        result = {
            "url": normalized_url,
            "verdict": "Safe",
            "risk_level": "Low",
            "risk_score": 0.0,
            "details": extracted["details"],
            "reasons": ["Domain is on the trusted allowlist"],
            "source": "allowlist",
        }
        return jsonify(result)

    if list_status == "block":
        result = {
            "url": normalized_url,
            "verdict": "Phishing",
            "risk_level": "High",
            "risk_score": 100.0,
            "details": extracted["details"],
            "reasons": ["Domain/URL is on the phishing blocklist"],
            "source": "blocklist",
        }
        return jsonify(result)

    # 2. Check 24-hour cache
    cached = get_cached_scan(normalized_url)
    if cached:
        cached["source"] = "cache"
        return jsonify(cached)

    # 3. Run ML model
    features = np.array([extracted["vector"]])
    phishing_prob = float(model.predict_proba(features)[0][1])
    risk_score = round(phishing_prob * 100, 1)

    if risk_score >= 70:
        verdict, risk_level = "Phishing", "High"
    elif risk_score >= 40:
        verdict, risk_level = "Suspicious", "Medium"
    else:
        verdict, risk_level = "Safe", "Low"

    result = {
        "url": normalized_url,
        "verdict": verdict,
        "risk_level": risk_level,
        "risk_score": risk_score,
        "details": extracted["details"],
        "reasons": extracted["reasons"],
        "source": "ml_model",
    }

    # 4. Save to MongoDB cache
    save_cached_scan(result)
    return jsonify(result)


@app.route("/api/feedback", methods=["POST"])
def submit_feedback():
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()
    predicted = (data.get("predicted_verdict") or "").strip()
    reported = (data.get("reported_verdict") or "").strip()
    note = (data.get("note") or "").strip()

    if not url or reported not in {"Safe", "Phishing"}:
        return jsonify({"error": "Provide a URL and reported_verdict ('Safe' or 'Phishing')."}), 400

    save_feedback(url, predicted, reported, note)
    return jsonify({"message": "Feedback saved. Thank you!"})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)