import os
from datetime import datetime, timezone
from urllib.parse import urlparse
from pymongo import MongoClient, ASCENDING
from dotenv import load_dotenv

load_dotenv()

MONGO_URI = os.getenv("MONGO_URI")
DB_NAME = os.getenv("MONGO_DB_NAME", "phishshield")
CACHE_TTL_SECONDS = int(os.getenv("CACHE_TTL_SECONDS", "86400"))  # 24 hours

if not MONGO_URI:
    raise ValueError("MONGO_URI is missing. Add it to backend/.env")

client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
db = client[DB_NAME]

scan_cache = db["scan_cache"]
url_lists = db["url_lists"]
feedback_col = db["feedback"]


def init_indexes():
    """Create indexes once on startup (safe to re-run)."""
    scan_cache.create_index([("url", ASCENDING)], unique=True)
    scan_cache.create_index(
        [("created_at", ASCENDING)],
        expireAfterSeconds=CACHE_TTL_SECONDS,
    )
    url_lists.create_index([("value", ASCENDING)], unique=True)
    feedback_col.create_index([("created_at", ASCENDING)])


def get_domain(url: str) -> str:
    hostname = urlparse(url).hostname or ""
    return hostname.lower().removeprefix("www.")


def check_url_lists(url: str):
    """Returns 'allow', 'block', or None."""
    domain = get_domain(url)
    match = url_lists.find_one({"value": {"$in": [url.lower(), domain]}})
    return match["type"] if match else None


def get_cached_scan(url: str):
    doc = scan_cache.find_one({"url": url.lower()}, {"_id": 0, "created_at": 0})
    return doc


def save_cached_scan(result: dict):
    doc = {
        **result,
        "url": result["url"].lower(),
        "created_at": datetime.now(timezone.utc),
    }
    scan_cache.update_one(
        {"url": doc["url"]},
        {"$set": doc},
        upsert=True,
    )


def save_feedback(url: str, predicted_verdict: str, reported_verdict: str, note: str = ""):
    feedback_col.insert_one({
        "url": url.lower(),
        "predicted_verdict": predicted_verdict,
        "reported_verdict": reported_verdict,
        "note": note.strip()[:300],
        "created_at": datetime.now(timezone.utc),
    })


def get_stats():
    total_cached = scan_cache.count_documents({})
    phishing_count = scan_cache.count_documents({"verdict": "Phishing"})
    suspicious_count = scan_cache.count_documents({"verdict": "Suspicious"})
    safe_count = scan_cache.count_documents({"verdict": "Safe"})
    feedback_count = feedback_col.count_documents({})
    return {
        "total_cached_scans": total_cached,
        "phishing": phishing_count,
        "suspicious": suspicious_count,
        "safe": safe_count,
        "feedback_reports": feedback_count,
    }