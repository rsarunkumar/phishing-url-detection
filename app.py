from flask import Flask, render_template, request, jsonify
import joblib

app = Flask(__name__)

# Load trained model
model = joblib.load("phishing_model.pkl")

# -------- FEATURE EXTRACTION --------
def extract_features(url):
    features = []
    features.append(len(url))
    features.append(url.count('.'))
    features.append(url.count('-'))
    features.append(url.count('@'))
    features.append(sum(c.isdigit() for c in url))
    features.append(1 if 'https' in url.lower() else 0)

    suspicious_words = ['login', 'bank', 'verify', 'secure', 'account']
    features.append(sum(word in url.lower() for word in suspicious_words))

    return features

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/predict", methods=["POST"])
@app.route("/predict", methods=["POST"])
def predict():
    data = request.get_json()

    if not data or "url" not in data or data["url"].strip() == "":
        return jsonify({"result": "❌ Please enter a valid URL"})

    url = data["url"].lower()

    features = extract_features(url)
    prediction = model.predict([features])[0]

    # -------- RULE BASED CHECK --------
    suspicious_keywords = ['login', 'bank', 'verify', 'secure', 'account']

    rule_phishing = (
        any(word in url for word in suspicious_keywords)
        and not url.startswith("https")
    )

    if rule_phishing:
        result = "⚠️ Phishing URL (Rule based)"
    else:
        result = "⚠️ Phishing URL" if prediction == 1 else "✅ Legitimate URL"

    return jsonify({"result": result})


if __name__ == "__main__":
    app.run(debug=True)
