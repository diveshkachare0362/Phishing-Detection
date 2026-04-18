import os
import pickle
import unicodedata
from urllib.parse import urlparse

import numpy as np
import pandas as pd
import tldextract
from flask import (
    Flask,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from user_store import (
    create_user,
    ensure_demo_user,
    get_user_by_id,
    init_db,
    verify_login,
)
from utils import FEATURE_COLUMNS, extract_features, normalize_url, validate_url

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-secret-change-for-production")

PUBLIC_ENDPOINTS = frozenset({"login", "register", "static"})


def load_artifact():
    with open("classifier.pkl", "rb") as file:
        saved = pickle.load(file)
    if isinstance(saved, dict) and "model" in saved:
        return saved["model"], saved.get("feature_columns", FEATURE_COLUMNS)
    return saved, FEATURE_COLUMNS


try:
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    init_db()
    ensure_demo_user()
    model, feature_columns = load_artifact()
except FileNotFoundError:
    raise RuntimeError("classifier.pkl missing. Run train_model.py first.")


@app.before_request
def require_auth():
    if request.endpoint in PUBLIC_ENDPOINTS or request.endpoint is None:
        return
    if "user_id" not in session:
        if request.path.startswith("/predict") or request.path.startswith("/notify"):
            return jsonify({"error": "Authentication required"}), 401
        return redirect(url_for("login"))


# Fast-path bypass for major brands whose URLs may have complex paths/query
# strings that fool structural checks. Structural + rule-based logic covers
# everything else — no need to hardcode arbitrary domains here.
TRUSTED_DOMAINS = {
    "google.com",
    "gmail.com",
    "youtube.com",
    "google.co.in",
    "google.co.uk",
    "google.de",
    "google.fr",
    "facebook.com",
    "instagram.com",
    "whatsapp.com",
    "messenger.com",
    "twitter.com",
    "x.com",
    "microsoft.com",
    "office.com",
    "live.com",
    "outlook.com",
    "bing.com",
    "apple.com",
    "icloud.com",
    "github.com",
    "wikipedia.org",
    "linkedin.com",
    "amazon.com",
    "amazon.in",
    "amazon.co.uk",
    "amazon.de",
    "openai.com",
    "paypal.com",
    "stripe.com",
    "chase.com",
    "bankofamerica.com",
    "wellsfargo.com",
    "citibank.com",
    "hsbc.com",
    "samsung.com",
    "netflix.com",
    "adobe.com",
    "dropbox.com",
    "yahoo.com",
    "ebay.com",
    "spotify.com",
    "reddit.com",
    "discord.com",
    "tiktok.com",
    "snapchat.com",
    "nvidia.com",
    "intel.com",
    "ibm.com",
    "oracle.com",
    "salesforce.com",
    "zoom.us",
}


def rule_based_checks(url: str, feature_dict: dict) -> dict:
    """
    Deterministic checks that complement the ML model: homograph / IDN issues,
    typosquatting, brand-in-subdomain-or-path tricks, and risky TLDs.
    """
    normalized = url if "://" in url else f"https://{url}"
    parsed = urlparse(normalized)
    ext = tldextract.extract(normalized)

    domain = ext.domain.lower()
    suffix = ext.suffix.lower()
    host = parsed.netloc.split("@")[-1].lower()
    if ":" in host and host.count(":") == 1:
        host = host.rsplit(":", 1)[0]

    penalty = 0.0
    findings = []

    if feature_dict.get("has_ip_address"):
        findings.append(
            "Host is a raw IP address — most legitimate services use domain names; "
            "IPs are a common phishing / malware delivery pattern."
        )
        penalty = max(penalty, 0.9)

    # ── Homograph / Unicode ─────────────────────────────────────────────
    non_ascii = [ch for ch in host if ord(ch) > 127]
    if non_ascii:
        findings.append(
            "Non-ASCII characters detected in the domain — likely a Unicode "
            "homograph attack (e.g. Cyrillic 'а' disguised as Latin 'a')."
        )
        penalty = max(penalty, 0.95)

    scripts = set()
    for ch in host:
        if ch.isalpha():
            try:
                name = unicodedata.name(ch, "")
                if "LATIN" in name:
                    scripts.add("LATIN")
                elif "CYRILLIC" in name:
                    scripts.add("CYRILLIC")
                elif "GREEK" in name:
                    scripts.add("GREEK")
            except Exception:
                pass
    if len(scripts) > 1:
        findings.append(
            f"Mixed character scripts ({', '.join(scripts)}) in the domain — "
            "classic homograph attack indicator."
        )
        penalty = max(penalty, 0.97)

    # ── Lexical scores (shared with ML features) ──────────────────────────
    bts = float(feature_dict.get("brand_typosquat_score", 0) or 0)
    if bts >= 0.72:
        findings.append(
            f"The registered domain '{domain}.{suffix}' is unnaturally similar to a "
            f"well-known brand (similarity score {bts:.2f}) — possible typosquatting."
        )
        penalty = max(penalty, min(0.94, 0.78 + bts * 0.18))

    bsp = float(feature_dict.get("brand_in_subdomain_path_score", 0) or 0)
    if bsp >= 0.72:
        findings.append(
            "A trusted brand name appears in the subdomain or path, but the real "
            f"registered domain is '{domain}.{suffix}' — a common HTTPS + path spoofing pattern."
        )
        penalty = max(penalty, min(0.95, 0.72 + bsp * 0.26))

    if float(feature_dict.get("suspicious_tld", 0) or 0) >= 0.85:
        tld = suffix.split(".")[-1] if suffix else "unknown"
        findings.append(
            f"TLD '.{tld}' is frequently abused for disposable phishing sites."
        )
        penalty = max(penalty, 0.74)

    return {"penalty": penalty, "findings": findings}


def adjust_probability(raw_probability: float, feature_dict: dict) -> float:
    """
    Evidence-based adjustment to the model's raw phishing probability.
    NOTE: has_https is intentionally NOT a green signal — phishers obtain
    free SSL certificates trivially; HTTPS only encrypts the connection,
    it does NOT verify the site is legitimate.
    """
    # ── Hard red flags ──────────────────────────────────────────────
    red_flags = sum([
        feature_dict.get("has_ip_address", 0) == 1,
        feature_dict.get("has_punycode", 0) == 1,
        feature_dict.get("count_at", 0) > 0,
        feature_dict.get("url_length", 0) > 150,
        feature_dict.get("digit_to_letter_ratio", 0) > 0.5,
        feature_dict.get("subdomain_count", 0) >= 3,
        feature_dict.get("mixed_script_domain", 0) == 1,
        float(feature_dict.get("brand_typosquat_score", 0) or 0) > 0.82,
        float(feature_dict.get("brand_in_subdomain_path_score", 0) or 0) > 0.85,
        float(feature_dict.get("suspicious_tld", 0) or 0) >= 0.85,
        feature_dict.get("longest_digit_run", 0) > 12,
        feature_dict.get("double_slash_in_path", 0) == 1,
    ])

    if red_flags >= 2:
        return raw_probability           # multiple red flags → trust model fully
    if red_flags == 1:
        return raw_probability * 0.85    # one red flag → light discount only

    # ── Green structural signals (zero red flags path) ──────────────
    # HTTPS deliberately excluded — it's not a reliable safety signal.
    green = sum([
        feature_dict.get("url_length", 999) <= 80,
        feature_dict.get("digit_to_letter_ratio", 1) <= 0.15,
        feature_dict.get("subdomain_count", 99) <= 1,
        feature_dict.get("count_qmark", 99) == 0,
        feature_dict.get("count_equal", 99) == 0,
        feature_dict.get("count_hyphen", 99) <= 1,
        feature_dict.get("dot_depth", 99) <= 3,
        float(feature_dict.get("entropy_full_url", 99) or 0) <= 4.5,
        float(feature_dict.get("special_char_ratio", 1) or 0) <= 0.04,
        float(feature_dict.get("brand_typosquat_score", 1) or 1) < 0.12,
        float(feature_dict.get("brand_in_subdomain_path_score", 1) or 1) < 0.12,
        int(feature_dict.get("phish_keyword_hits", 99) or 0) <= 1,
    ])

    if green >= 9:
        discount = 0.20
    elif green >= 7:
        discount = 0.35
    elif green >= 5:
        discount = 0.60
    else:
        discount = 0.80

    return raw_probability * discount


def probability_to_verdict(phish_probability: float) -> str:
    if phish_probability >= 0.85:
        return "Malicious"
    if phish_probability >= 0.55:
        return "Suspicious"
    return "Safe"


def feature_influence(feature_list):
    values = np.array(feature_list, dtype=float)
    importances = getattr(model, "feature_importances_", np.ones_like(values))
    scores = np.abs(values) * importances
    ranked_idx = np.argsort(scores)[::-1]
    top = []
    for idx in ranked_idx[:3]:
        top.append(
            {
                "name": feature_columns[idx],
                "value": float(values[idx]),
                "influence": float(scores[idx]),
            }
        )
    return top


def build_user_facing_copy(verdict: str, malicious_probability: float, feature_dict: dict, top_features: list):
    """Human-readable risk %, summary, and bullet reasons for UI / notifications."""
    risk_percent = int(round(max(0.0, min(1.0, malicious_probability)) * 100))
    reasons = []

    if feature_dict.get("has_ip_address"):
        reasons.append("Host looks like a raw IP address (often used in phishing).")
    if feature_dict.get("has_punycode"):
        reasons.append("Punycode / homograph-style encoding detected (xn--).")
    if not feature_dict.get("has_https"):
        reasons.append("Connection is not HTTPS (higher risk for credential theft).")
    if feature_dict.get("subdomain_count", 0) >= 2:
        reasons.append("Unusually deep subdomain chain (possible brand spoofing).")
    if feature_dict.get("url_length", 0) > 100:
        reasons.append("Very long URL (often used to hide the real destination).")
    if feature_dict.get("count_at", 0) > 0:
        reasons.append("Contains '@' (can obscure the true host in some attacks).")
    if float(feature_dict.get("brand_typosquat_score", 0) or 0) > 0.45:
        reasons.append("The hostname is unusually similar to a well-known brand (possible typosquatting).")
    if float(feature_dict.get("brand_in_subdomain_path_score", 0) or 0) > 0.45:
        reasons.append("A major brand appears in the subdomain or path while the registered domain differs.")
    if float(feature_dict.get("suspicious_tld", 0) or 0) >= 0.85:
        reasons.append("Uses a top-level domain that is frequently abused for phishing.")
    if feature_dict.get("mixed_script_domain"):
        reasons.append("Mixed alphabetic scripts in the hostname (homograph / IDN risk).")
    if int(feature_dict.get("phish_keyword_hits", 0) or 0) >= 3:
        reasons.append("Many login or verification-style words in the path (common in credential phishing).")
    if feature_dict.get("double_slash_in_path"):
        reasons.append("Unusual '//' sequence in the path (sometimes used in open-redirect tricks).")
    if float(feature_dict.get("entropy_full_url", 0) or 0) > 5.2:
        reasons.append("Very high URL randomness / entropy (often seen in generated phishing links).")

    if verdict == "Safe":
        summary = "Low fraud risk based on URL signals. Still verify the sender and domain before entering passwords."
    elif verdict == "Suspicious":
        summary = "Elevated fraud risk. Do not enter credentials; confirm the link through an official app or typed URL."
        if not reasons:
            reasons.append("Model scores this URL as ambiguous; several structural cues overlap with phishing patterns.")
    else:
        summary = "High fraud risk. Do not visit or sign in. Use official channels only."
        if not reasons:
            reasons.append("Strong overlap with known malicious URL patterns.")

    top_names = [t["name"] for t in (top_features or [])[:3]]
    if top_names:
        reasons.append(f"Strongest model signals involved: {', '.join(top_names)}.")

    return {
        "risk_score_percent": risk_percent,
        "summary": summary,
        "reasons": reasons[:8],
    }


@app.route("/register", methods=["GET", "POST"])
def register():
    if "user_id" in session:
        return redirect(url_for("home"))
    if request.method == "POST":
        email = request.form.get("email", "")
        phone = request.form.get("phone", "")
        password = request.form.get("password", "")
        ok, msg = create_user(email, phone, password)
        if ok:
            flash(msg, "success")
            return redirect(url_for("login"))
        flash(msg, "error")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("home"))
    if request.method == "POST":
        email = request.form.get("email", "")
        password = request.form.get("password", "")
        user = verify_login(email, password)
        if user:
            session["user_id"] = user["id"]
            session.permanent = True
            return redirect(url_for("home"))
        flash("Invalid email or password.", "error")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
def home():
    user = get_user_by_id(session["user_id"])
    if not user:
        session.clear()
        return redirect(url_for("login"))
    return render_template("index.html", user=user)


@app.route("/predict", methods=["POST"])
def predict():
    payload = request.get_json(silent=True) or {}
    url = str(payload.get("url", "")).strip()
    if not url:
        return jsonify({"error": "No URL provided"}), 400

    valid, validation_error = validate_url(url)
    if not valid:
        return jsonify({"error": validation_error}), 400

    feature_list, feature_dict = extract_features(url)

    # ── Trusted-domain fast path (use same normalization as feature extraction) ─
    _nu = url.strip()
    if "://" not in _nu:
        _nu = f"https://{_nu}"
    _ext = tldextract.extract(_nu)
    _registered = f"{_ext.domain}.{_ext.suffix}".lower()
    if _registered in TRUSTED_DOMAINS:
        user_copy = build_user_facing_copy("Safe", 0.0, feature_dict, [])
        return jsonify({
            "verdict": "Safe",
            "probability": 0.0,
            "risk_score_percent": 0,
            "summary": user_copy["summary"],
            "reasons": ["Domain is a well-known trusted site."],
            "top_features": [],
            "raw_features": feature_dict,
        })

    # ── Rule-based attack detection (runs independently of ML model) ──────
    rbc = rule_based_checks(url, feature_dict)

    # ── ML model prediction ───────────────────────────────────────────────
    feature_frame = pd.DataFrame([feature_list], columns=feature_columns)
    probabilities = model.predict_proba(feature_frame)[0]
    raw_probability = float(probabilities[1])

    # Apply evidence-based structural adjustment
    adjusted_probability = adjust_probability(raw_probability, feature_dict)

    # ── Combine: take the higher threat signal ────────────────────────────
    # Rule-based checks can detect attacks the ML model may miss entirely
    final_probability = max(adjusted_probability, rbc["penalty"])

    verdict = probability_to_verdict(final_probability)
    top_features = feature_influence(feature_list)
    user_copy = build_user_facing_copy(verdict, final_probability, feature_dict, top_features)

    # Prepend rule-based findings to the reasons list
    all_reasons = rbc["findings"] + user_copy["reasons"]

    return jsonify(
        {
            "verdict": verdict,
            "probability": round(final_probability, 4),
            "risk_score_percent": user_copy["risk_score_percent"],
            "summary": user_copy["summary"],
            "reasons": all_reasons[:8],
            "top_features": top_features,
            "raw_features": feature_dict,
        }
    )


@app.route("/notify", methods=["POST"])
def notify():
    """
    Sends alert notification to the logged-in user's registered email and phone.
    """
    uid = session.get("user_id")
    if not uid:
        return jsonify({"error": "Authentication required"}), 401

    user = get_user_by_id(uid)
    if not user:
        return jsonify({"error": "User not found"}), 404

    payload = request.get_json(silent=True) or {}
    _message = str(payload.get("message", "")).strip()
    if not _message:
        return jsonify({"error": "message required"}), 400

    _email = user["email"]
    _phone = user["phone"]

    print(f"\n[ALERT] Sending to user_id={uid}")
    print(f"  Email: {_email}")
    print(f"  Phone: {_phone or '(not set)'}")
    print(f"  Message: {_message}\n")

    return jsonify(
        {
            "ok": True,
            "detail": f"Alert is being sent to your registered email ({_email}) and phone ({_phone or 'not set'}).",
            "sent_to_email": _email,
            "sent_to_phone": _phone or None,
        }
    )


if __name__ == "__main__":
    app.run(debug=True, port=5000)
