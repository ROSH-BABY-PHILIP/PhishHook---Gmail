import os
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    classification_report,
    roc_auc_score,
    accuracy_score,
    roc_curve,
    confusion_matrix,
)
from sklearn.calibration import CalibratedClassifierCV
from imblearn.over_sampling import SMOTE
import joblib
import warnings
import json

warnings.filterwarnings("ignore", category=UserWarning)

# ---------------------------
# Setup
# ---------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
csv_path = os.path.join(BASE_DIR, "emails.csv")
model_dir = os.path.join(BASE_DIR, "model")
os.makedirs(model_dir, exist_ok=True)

if not os.path.exists(csv_path):
    raise FileNotFoundError(f"Dataset not found: {csv_path}")

# ---------------------------
# 2️⃣ Load Dataset
# ---------------------------
df = pd.read_csv(csv_path)
print("\nSUCCESS: CSV loaded successfully.")
print(f"Dataset size: {len(df)}")

for col in ["subject", "from", "body", "label"]:
    if col not in df.columns:
        raise ValueError(f"Missing required column: {col}")
    df[col] = df[col].astype(str).fillna("")

df["text"] = (df["subject"] + " " + df["from"] + " " + df["body"]).str.strip()

# --- Label mapping ---
label_map = {"phishing": 1, "spam": 1, "legit": 0, "ham": 0, "safe": 0}
df["label_clean"] = df["label"].str.lower().map(label_map)
invalid_rows = df[df["label_clean"].isnull()]
if not invalid_rows.empty:
    print(f"WARNING: Dropping {len(invalid_rows)} rows with invalid labels.")
    df = df.dropna(subset=["label_clean"])
df["label_clean"] = df["label_clean"].astype(int)

print("\nLabel counts:")
print(df["label_clean"].value_counts())

if df["label_clean"].nunique() < 2:
    raise ValueError("Dataset must contain both phishing and legit samples.")

# ---------------------------
# 3️⃣ Train/Test Split
# ---------------------------
X_train, X_test, y_train, y_test = train_test_split(
    df["text"],
    df["label_clean"],
    test_size=0.2,
    random_state=42,
    stratify=df["label_clean"],
)
print(f"\nTraining: {len(X_train)}, Testing: {len(X_test)}")

# ---------------------------
# TF-IDF Vectorization
# ---------------------------
vectorizer = TfidfVectorizer(
    lowercase=True, max_features=8000, ngram_range=(1, 2)
)
X_train_vec = vectorizer.fit_transform(X_train)
X_test_vec = vectorizer.transform(X_test)

# ---------------------------
# Balance with SMOTE
# ---------------------------
print("\nApplying SMOTE...")
if len(set(y_train)) > 1 and min(pd.Series(y_train).value_counts()) > 1:
    sm = SMOTE(random_state=42)
    X_train_bal, y_train_bal = sm.fit_resample(X_train_vec, y_train)
    print("SUCCESS: SMOTE applied. Class counts:", pd.Series(y_train_bal).value_counts().to_dict())
else:
    print("WARNING: Not enough samples for SMOTE. Skipping.")
    X_train_bal, y_train_bal = X_train_vec, y_train

# ---------------------------
# Train Models
# ---------------------------
print("\nTraining Logistic Regression...")
log_base = LogisticRegression(max_iter=400, class_weight="balanced", n_jobs=-1,C=0.01)
log_model = CalibratedClassifierCV(
    log_base, 
    method='isotonic', 
    cv=5)
log_model.fit(X_train_bal, y_train_bal)
y_proba_log = log_model.predict_proba(X_test_vec)[:, 1]
y_pred_log = (y_proba_log >= 0.5).astype(int)

print("Training Random Forest...")
rf_base = RandomForestClassifier(
    n_estimators=300,
    max_depth=30,
    class_weight="balanced_subsample",
    random_state=42,
    n_jobs=-1,
)
rf_model = rf_base
rf_model.fit(X_train_bal, y_train_bal)
y_proba_rf = rf_model.predict_proba(X_test_vec)[:, 1]
y_pred_rf = (y_proba_rf >= 0.5).astype(int)

# ---------------------------
# Evaluate & Compare
# ---------------------------
def safe_roc(y_true, y_score):
    try:
        return roc_auc_score(y_true, y_score)
    except ValueError:
        return 0.0

results = {
    "Logistic Regression": {
        "Accuracy": accuracy_score(y_test, y_pred_log),
        "ROC-AUC": safe_roc(y_test, y_proba_log),
    },
    "Random Forest": {
        "Accuracy": accuracy_score(y_test, y_pred_rf),
        "ROC-AUC": safe_roc(y_test, y_proba_rf),
    },
}

print("\nModel Performance:")
for name, m in results.items():
    print(f" - {name}: Accuracy={m['Accuracy']:.3f}, ROC-AUC={m['ROC-AUC']:.3f}")

print("\nConfusion Matrices:")
print("Logistic Regression:\n", confusion_matrix(y_test, y_pred_log))
print("Random Forest:\n", confusion_matrix(y_test, y_pred_rf))

# ---------------------------
# Select Best Model
# ---------------------------
best_model_name = max(results, key=lambda m: results[m]["ROC-AUC"])
best_model = log_model if best_model_name == "Logistic Regression" else rf_model
best_proba = y_proba_log if best_model_name == "Logistic Regression" else y_proba_rf
print(f"\nBest Model: {best_model_name}")

# ---------------------------
# Compute Optimal Threshold
# ---------------------------
fpr, tpr, thresholds = roc_curve(y_test, best_proba)
optimal_idx = np.argmax(tpr - fpr)
optimal_threshold = round(thresholds[optimal_idx], 3)
#if optimal_threshold < 0.4 or optimal_threshold > 0.7:
   # print(f"⚠️ Threshold {optimal_threshold} looks extreme; resetting to 0.5.")
    #optimal_threshold = 0.5
print(f"Optimal Threshold Found: {optimal_threshold}")

# ---------------------------
# Save Artifacts
# ---------------------------
joblib.dump(best_model, os.path.join(model_dir, "phishing_model.pkl"))
joblib.dump(vectorizer, os.path.join(model_dir, "vectorizer.pkl"))
with open(os.path.join(model_dir, "metrics.json"), "w") as f:
    json.dump(results, f, indent=2)
with open(os.path.join(model_dir, "threshold.txt"), "w") as f:
    f.write(str(optimal_threshold))

print(f"\nSUCCESS: Model, Vectorizer, and Threshold saved in: {model_dir}")

# ---------------------------
# Plot Confusion Matrix
# ---------------------------
cm = confusion_matrix(y_test, (best_proba >= optimal_threshold).astype(int))
fig, ax = plt.subplots(figsize=(4, 3))
ax.imshow(cm, cmap="Blues")
ax.set_title("Confusion Matrix")
ax.set_xlabel("Predicted")
ax.set_ylabel("True")
for i in range(2):
    for j in range(2):
        ax.text(j, i, cm[i, j], ha="center", va="center", color="black")
plt.tight_layout()
plt.savefig(os.path.join(model_dir, "confusion_matrix.png"))
plt.close()

# ---------------------------
# Demo Predictions
# ---------------------------
sample_emails = [
    {
        "subject": "Your account has been suspended",
        "from": "Security Team <alert@secure.com>",
        "body": "Please reset your password now by clicking this link.",
    },
    {
        "subject": "SIP: Units allocated",
        "from": "Groww <noreply@groww.in>",
        "body": "Your SIP has been processed successfully.",
    },
    {
        "subject": "I’ll never give up on you 💚",
        "from": "Duolingo <hello@duolingo.com>",
        "body": "Keep learning and reach your next milestone!",
    },
]

df_pred = pd.DataFrame(sample_emails)
df_pred["text"] = (
    df_pred["subject"] + " " + df_pred["from"] + " " + df_pred["body"]
).str.strip()

X_new = vectorizer.transform(df_pred["text"])
proba = best_model.predict_proba(X_new)[:, 1]
df_pred["phishing_probability"] = np.round(proba, 3)
df_pred["prediction"] = np.where(proba >= optimal_threshold, "phishing", "legit")

print("\nSample Predictions:")
print(df_pred[["subject", "phishing_probability", "prediction"]])
