import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score

# -------- FEATURE EXTRACTION --------
def extract_features(url):
    features = []
    features.append(len(url))                      # URL length
    features.append(url.count('.'))                # dot count
    features.append(url.count('-'))                # hyphen count
    features.append(url.count('@'))                # @ count
    features.append(sum(c.isdigit() for c in url)) # digit count
    features.append(1 if 'https' in url.lower() else 0)

    suspicious_words = ['login', 'bank', 'verify', 'secure', 'account']
    features.append(sum(word in url.lower() for word in suspicious_words))

    return features

# -------- LOAD DATASET --------
data = pd.read_csv("phishing_urls.csv")

X = data['url'].apply(extract_features).tolist()
y = data['Type']

# -------- SPLIT DATA --------
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

# -------- TRAIN MODEL --------
model = RandomForestClassifier(n_estimators=100)
model.fit(X_train, y_train)

# -------- TEST MODEL --------
predictions = model.predict(X_test)
accuracy = accuracy_score(y_test, predictions)
print("Model Accuracy:", accuracy)

# -------- SAVE MODEL --------
joblib.dump(model, "phishing_model.pkl")
print("Model saved as phishing_model.pkl")
