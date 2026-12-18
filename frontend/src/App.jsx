import { useEffect, useState } from "react";
import "./App.css";

const API_BASE = "http://127.0.0.1:5000/api";

const SOURCE_LABELS = {
  ml_model: "Fresh ML Scan",
  cache: "Cached (24h)",
  allowlist: "Trusted Allowlist",
  blocklist: "Known Blocklist",
};

export default function App() {
  const [url, setUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);
  const [stats, setStats] = useState(null);
  const [feedbackMsg, setFeedbackMsg] = useState("");
  const [feedbackSending, setFeedbackSending] = useState(false);

  async function fetchStats() {
    try {
      const res = await fetch(`${API_BASE}/stats`);
      if (res.ok) {
        setStats(await res.json());
      }
    } catch {
      // Keep UI usable even if stats call fails initially
    }
  }

  useEffect(() => {
    fetchStats();
  }, []);

  async function handleSubmit(e) {
    e.preventDefault();
    if (!url.trim()) return;

    setLoading(true);
    setError("");
    setResult(null);
    setFeedbackMsg("");

    try {
      const res = await fetch(`${API_BASE}/scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: url.trim() }),
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || "Failed to analyze URL.");
      }

      setResult(data);
      fetchStats();
    } catch (err) {
      setError(err.message || "Could not connect to the Flask backend.");
    } finally {
      setLoading(false);
    }
  }

  async function handleFeedback(reportedVerdict) {
    if (!result) return;
    setFeedbackSending(true);
    setFeedbackMsg("");

    try {
      const res = await fetch(`${API_BASE}/feedback`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: result.url,
          predicted_verdict: result.verdict,
          reported_verdict: reportedVerdict,
          note: "User flagged via web UI",
        }),
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || "Could not submit feedback.");
      }

      setFeedbackMsg(data.message || "Feedback saved. Thank you!");
      fetchStats();
    } catch (err) {
      setFeedbackMsg(err.message || "Failed to send feedback.");
    } finally {
      setFeedbackSending(false);
    }
  }

  return (
    <div className="container">
      <header className="header">
        <h1>PhishShield</h1>
        <p>Real-time URL phishing detection with smart caching & zero user tracking.</p>
      </header>

      {stats && (
        <div className="stats-bar">
          <div className="stat-item">
            <span className="stat-value">{stats.total_cached_scans}</span>
            <span className="stat-label">Cached Scans</span>
          </div>
          <div className="stat-item">
            <span className="stat-value danger">{stats.phishing}</span>
            <span className="stat-label">Phishing</span>
          </div>
          <div className="stat-item">
            <span className="stat-value warn">{stats.suspicious}</span>
            <span className="stat-label">Suspicious</span>
          </div>
          <div className="stat-item">
            <span className="stat-value safe">{stats.safe}</span>
            <span className="stat-label">Safe</span>
          </div>
        </div>
      )}

      <form className="scan-form" onSubmit={handleSubmit}>
        <input
          type="text"
          placeholder="Enter a URL (e.g., https://example.com)"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          disabled={loading}
        />
        <button type="submit" disabled={loading || !url.trim()}>
          {loading ? "Scanning..." : "Scan URL"}
        </button>
      </form>

      {error && <div className="error-box">{error}</div>}

      {result && (
        <section className={`result-card ${result.risk_level.toLowerCase()}`}>
          <div className="result-header">
            <div>
              <div className="badges">
                <span className="badge">{result.verdict}</span>
                <span className="source-badge">
                  {SOURCE_LABELS[result.source] || result.source}
                </span>
              </div>
              <h2>{result.risk_score}% Phishing Risk</h2>
            </div>
            <span className="risk-label">{result.risk_level} Risk</span>
          </div>

          <p className="scanned-url">{result.url}</p>

          <div className="details-grid">
            <div>
              <strong>HTTPS:</strong> {result.details.is_https ? "Yes" : "No"}
            </div>
            <div>
              <strong>URL Length:</strong> {result.details.url_length}
            </div>
            <div>
              <strong>Raw IP:</strong> {result.details.has_ip ? "Yes" : "No"}
            </div>
            <div>
              <strong>Subdomains:</strong> {result.details.subdomains}
            </div>
          </div>

          {result.reasons.length > 0 ? (
            <div className="reasons">
              <h3>Flagged Indicators</h3>
              <ul>
                {result.reasons.map((reason, idx) => (
                  <li key={idx}>{reason}</li>
                ))}
              </ul>
            </div>
          ) : (
            <p className="clean-note">No obvious suspicious URL patterns detected.</p>
          )}

          <div className="feedback-box">
            <span>Wrong result? Report it anonymously:</span>
            <div className="feedback-actions">
              <button
                type="button"
                className="btn-outline"
                disabled={feedbackSending}
                onClick={() => handleFeedback("Safe")}
              >
                Mark Safe
              </button>
              <button
                type="button"
                className="btn-outline btn-danger"
                disabled={feedbackSending}
                onClick={() => handleFeedback("Phishing")}
              >
                Mark Phishing
              </button>
            </div>
            {feedbackMsg && <p className="feedback-msg">{feedbackMsg}</p>}
          </div>
        </section>
      )}
    </div>
  );
}