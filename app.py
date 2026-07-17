from flask import Flask, redirect, url_for, session, request, jsonify, render_template, flash
from google_auth_oauthlib.flow import Flow
from googleapiclient.discovery import build
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
import os
import sys
import joblib
import base64
import numpy as np
import datetime
from collections import deque
import json
import werkzeug.utils
from functools import lru_cache
from flask_caching import Cache

# Set UTF-8 encoding for Windows console
if sys.platform == 'win32':
    import io
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

# ---------------------------
# Flask Setup
# ---------------------------
app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "change-me")

# ---------------------------
# Gmail API Setup
# ---------------------------
SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]
CLIENT_SECRETS_FILE = r"P:\PROJECTPHISHHOOK\credentials.json"
REDIRECT_URI = os.getenv("OAUTH_REDIRECT_URI", "http://127.0.0.1:5000/callback")
TOKEN_FILE = r"P:\PROJECTPHISHHOOK\token.json"
UPLOAD_FOLDER = r"P:\PROJECTPHISHHOOK"
ALLOWED_EXTENSIONS = {'json'}

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size

# Configure caching
app.config['CACHE_TYPE'] = 'SimpleCache'
app.config['CACHE_DEFAULT_TIMEOUT'] = 300  # 5 minutes
cache = Cache(app)

# ---------------------------
# Load Model, Vectorizer, and Threshold
# ---------------------------
model, vectorizer, threshold = None, None, 0.5

try:
    model = joblib.load("model/phishing_model.pkl")
    vectorizer = joblib.load("model/vectorizer.pkl")

    threshold_path = "model/threshold.txt"
    if os.path.exists(threshold_path):
        with open(threshold_path, "r") as f:
            threshold = float(f.read().strip())
    if threshold < 0.9:
        try:
            print(f"WARNING: Overriding calculated threshold of {threshold:.3f} to 0.9 for safety.")
        except UnicodeEncodeError:
            print("WARNING: Overriding calculated threshold to 0.9 for safety.")
        threshold = 0.9
    try:
        print(f"SUCCESS: Model loaded successfully. Using threshold={threshold:.2f}")
    except UnicodeEncodeError:
        print(f"SUCCESS: Model loaded successfully. Using threshold={threshold:.2f}")
except Exception as e:
    try:
        print(f"WARNING: Model not found or failed to load: {e}")
    except UnicodeEncodeError:
        print(f"WARNING: Model not found or failed to load: {str(e).encode('ascii', 'replace').decode('ascii')}")
# ---------------------------
# Helper Variables
# ---------------------------
prediction_logs = deque(maxlen=50)  # store recent predictions

# ---------------------------
# Helper Functions
# ---------------------------
def allowed_file(filename):
    """Check if file has allowed extension."""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def log_prediction(email_from, subject, prob, prediction):
    """Prints and stores prediction logs."""
    log_entry = {
        "time": datetime.datetime.now().strftime("%H:%M:%S"),
        "from": email_from[:80],
        "subject": subject[:80],
        "probability": round(prob, 3),
        "prediction": prediction,
    }
    prediction_logs.appendleft(log_entry)
    try:
        print(f"[{log_entry['time']}] From: {log_entry['from']:<50} | "
              f"Subject: {log_entry['subject']:<50} | "
              f"Prob: {log_entry['probability']:.3f} | Pred: {log_entry['prediction']}")
    except UnicodeEncodeError:
        # Fallback for encoding issues
        print(f"[{log_entry['time']}] From: {log_entry['from'].encode('ascii', 'replace').decode('ascii'):<50} | "
              f"Subject: {log_entry['subject'].encode('ascii', 'replace').decode('ascii'):<50} | "
              f"Prob: {log_entry['probability']:.3f} | Pred: {log_entry['prediction']}")

@cache.memoize(timeout=300)
def get_gmail_service():
    """Authenticate and return Gmail service with caching."""
    creds = None
    if os.path.exists(TOKEN_FILE):
        try:
            creds = Credentials.from_authorized_user_file(TOKEN_FILE, SCOPES)
        except Exception as e:
            try:
                print(f"Error loading credentials: {e}")
            except UnicodeEncodeError:
                print(f"Error loading credentials: {str(e).encode('ascii', 'replace').decode('ascii')}")
            return None
    
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            try:
                creds.refresh(Request())
                with open(TOKEN_FILE, "w") as token:
                    token.write(creds.to_json())
            except Exception as e:
                try:
                    print(f"Error refreshing credentials: {e}")
                except UnicodeEncodeError:
                    print(f"Error refreshing credentials: {str(e).encode('ascii', 'replace').decode('ascii')}")
                return None
        else:
            return None
    
    try:
        return build("gmail", "v1", credentials=creds)
    except Exception as e:
        try:
            print(f"Error building Gmail service: {e}")
        except UnicodeEncodeError:
            print(f"Error building Gmail service: {str(e).encode('ascii', 'replace').decode('ascii')}")
        return None

def extract_message_text(message):
    """Extract plain text body from Gmail message."""
    payload = message.get("payload", {})
    if "data" in payload.get("body", {}):
        return base64.urlsafe_b64decode(payload["body"]["data"]).decode("utf-8", errors="ignore")
    for part in payload.get("parts", []):
        if part.get("mimeType") == "text/plain" and "data" in part.get("body", {}):
            return base64.urlsafe_b64decode(part["body"]["data"]).decode("utf-8", errors="ignore")
    return ""

@lru_cache(maxsize=1000)
def predict_email_risk_cached(headers_tuple, text):
    """Cached version of predict_email_risk for performance."""
    headers = dict(headers_tuple)
    return predict_email_risk(headers, text)

def predict_email_risk(headers, text):
    """Predict phishing probability and label for a single email."""
    if not (model and vectorizer):
        return None, "unknown"

    combined_text = (headers.get("Subject", "") + " " + headers.get("From", "") + " " + text).strip()
    if not combined_text:
        return None, "unknown"

    X_vec = vectorizer.transform([combined_text])
    prob = model.predict_proba(X_vec)[0][1]
    prediction = "phishing" if prob >= threshold else "legit"

    log_prediction(headers.get("From", ""), headers.get("Subject", ""), prob, prediction)
    return round(float(prob), 3), prediction

def batch_predict_emails(email_data_list):
    """Batch process multiple emails for better performance."""
    if not (model and vectorizer):
        return [(None, "unknown")] * len(email_data_list)
    
    combined_texts = []
    for headers, text in email_data_list:
        combined = (headers.get("Subject", "") + " " + headers.get("From", "") + " " + text).strip()
        combined_texts.append(combined)
    
    X_vec = vectorizer.transform(combined_texts)
    probs = model.predict_proba(X_vec)[:, 1]
    predictions = ["phishing" if prob >= threshold else "legit" for prob in probs]
    
    results = []
    for i, (headers, text) in enumerate(email_data_list):
        prob = round(float(probs[i]), 3)
        pred = predictions[i]
        log_prediction(headers.get("From", ""), headers.get("Subject", ""), prob, pred)
        results.append((prob, pred))
    
    return results

# ---------------------------
# Routes
# ---------------------------
@app.route("/")
def index():
    # Simply show the index page - no auto-redirect
    credentials_exist = os.path.exists(CLIENT_SECRETS_FILE)
    return render_template("index.html", credentials_exist=credentials_exist)

@app.route("/upload_credentials", methods=["POST"])
def upload_credentials():
    """Handle Google OAuth credentials JSON file upload."""
    if 'credentials_file' not in request.files:
        flash('No file selected', 'error')
        return redirect(url_for('index'))
    
    file = request.files['credentials_file']
    if file.filename == '':
        flash('No file selected', 'error')
        return redirect(url_for('index'))
    
    if file and allowed_file(file.filename):
        try:
            # Validate JSON structure
            content = json.load(file)
            if 'installed' not in content and 'web' not in content:
                flash('Invalid credentials file format. Must be a Google OAuth client secrets JSON.', 'error')
                return redirect(url_for('index'))
            
            # Reset file pointer and save
            file.seek(0)
            filename = 'credentials.json'
            file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
            
            # Update CLIENT_SECRETS_FILE path
            global CLIENT_SECRETS_FILE
            CLIENT_SECRETS_FILE = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            
            flash('Credentials uploaded successfully! You can now authorize with Google.', 'success')
            return redirect(url_for('index'))
        except json.JSONDecodeError:
            flash('Invalid JSON file. Please upload a valid Google OAuth credentials JSON.', 'error')
            return redirect(url_for('index'))
        except Exception as e:
            flash(f'Error uploading file: {str(e)}', 'error')
            return redirect(url_for('index'))
    else:
        flash('Invalid file type. Please upload a JSON file.', 'error')
        return redirect(url_for('index'))

@app.route("/authorize")
def authorize():
    if not os.path.exists(CLIENT_SECRETS_FILE):
        flash('Credentials file not found. Please upload your Google OAuth credentials JSON.', 'error')
        return redirect(url_for('index'))
    
    try:
        flow = Flow.from_client_secrets_file(
            CLIENT_SECRETS_FILE, scopes=SCOPES, redirect_uri=REDIRECT_URI
        )
        auth_url, state = flow.authorization_url(
            access_type="offline", include_granted_scopes="true", prompt="consent"
        )
        session["state"] = state
        return redirect(auth_url)
    except Exception as e:
        flash(f'Authorization error: {str(e)}', 'error')
        return redirect(url_for('index'))

@app.route("/callback")
def oauth2callback():
    try:
        state = session.get("state")
        if not state:
            flash('OAuth state missing. Please try authorization again.', 'error')
            return redirect(url_for('index'))
        
        flow = Flow.from_client_secrets_file(
            CLIENT_SECRETS_FILE, scopes=SCOPES, state=state, redirect_uri=REDIRECT_URI
        )
        flow.fetch_token(authorization_response=request.url)
        creds = flow.credentials
        os.makedirs(os.path.dirname(TOKEN_FILE), exist_ok=True)
        with open(TOKEN_FILE, "w") as token:
            token.write(creds.to_json())
        
        # Set session as authenticated
        session['authenticated'] = True
        try:
            print("SUCCESS: Token saved successfully.")
        except UnicodeEncodeError:
            print("SUCCESS: Token saved successfully.")
        return redirect(url_for("emails_dashboard"))
    except Exception as e:
        try:
            print(f"OAuth Error: {e}")
        except UnicodeEncodeError:
            print(f"OAuth Error: {str(e).encode('ascii', 'replace').decode('ascii')}")
        session.pop('authenticated', None)
        flash(f'OAuth callback failed: {str(e)}', 'error')
        return redirect(url_for('index'))

@app.route("/emails")
def emails_dashboard():
    # Check session authentication first
    if not session.get('authenticated'):
        flash('Please authorize with Google first.', 'error')
        return redirect(url_for("index"))
    
    try:
        # Check if we have valid authentication
        if not os.path.exists(TOKEN_FILE):
            session.pop('authenticated', None)
            flash('Session expired. Please authorize again.', 'error')
            return redirect(url_for("index"))
        
        service = get_gmail_service()
        if not service:
            # Token might be expired, clear it and redirect to authorize
            session.pop('authenticated', None)
            if os.path.exists(TOKEN_FILE):
                try:
                    os.remove(TOKEN_FILE)
                except:
                    pass
            flash('Session expired. Please authorize again.', 'error')
            return redirect(url_for("index"))

        results = service.users().messages().list(userId="me", labelIds=["INBOX"], maxResults=50,q='in:inbox').execute()
        messages = results.get("messages", [])

        # Collect email data for batch processing
        email_data_list = []
        message_metadata = []
        
        for msg in messages:
            try:
                msg_data = service.users().messages().get(userId="me", id=msg["id"], format="metadata", metadataHeaders=["From", "Subject", "Date"]).execute()
                headers = {h["name"]: h["value"] for h in msg_data.get("payload", {}).get("headers", [])}
                # Get full message for body text
                full_msg = service.users().messages().get(userId="me", id=msg["id"]).execute()
                text = extract_message_text(full_msg)
                
                email_data_list.append((headers, text))
                message_metadata.append({
                    "id": msg["id"],
                    "from": headers.get("From", ""),
                    "subject": headers.get("Subject", "(No Subject)"),
                    "date": headers.get("Date", "")
                })
            except Exception as e:
                try:
                    print(f"Error fetching message {msg.get('id', 'unknown')}: {e}")
                except UnicodeEncodeError:
                    print(f"Error fetching message {msg.get('id', 'unknown')}: {str(e).encode('ascii', 'replace').decode('ascii')}")
                continue

        # Batch process predictions
        prediction_results = batch_predict_emails(email_data_list)
        
        # Combine results
        email_list = []
        for i, metadata in enumerate(message_metadata):
            if i < len(prediction_results):
                phishing_prob, prediction = prediction_results[i]
                email_list.append({
                    **metadata,
                    "phishing_probability": phishing_prob,
                    "prediction": prediction
                })

        return render_template("emails.html", emails=email_list)
    except Exception as e:
        flash(f'Error fetching emails: {str(e)}', 'error')
        return redirect(url_for('index'))

@app.route("/api/emails")
def emails_json():
    try:
        service = get_gmail_service()
        if not service:
            return jsonify({"error": "Not authenticated"}), 401

        results = service.users().messages().list(userId="me", labelIds=["INBOX"], maxResults=5,q='in:inbox').execute()
        messages = results.get("messages", [])

        email_list = []
        for msg in messages:
            try:
                msg_data = service.users().messages().get(userId="me", id=msg["id"]).execute()
                headers = {h["name"]: h["value"] for h in msg_data.get("payload", {}).get("headers", [])}
                text = extract_message_text(msg_data)

                phishing_prob, prediction = predict_email_risk(headers, text)
                email_list.append({
                    "id": msg["id"],
                    "from": headers.get("From", ""),
                    "subject": headers.get("Subject", "(No Subject)"),
                    "date": headers.get("Date", ""),
                    "phishing_probability": phishing_prob,
                    "prediction": prediction
                })
            except Exception as e:
                try:
                    print(f"Error processing message {msg.get('id', 'unknown')}: {e}")
                except UnicodeEncodeError:
                    print(f"Error processing message {msg.get('id', 'unknown')}: {str(e).encode('ascii', 'replace').decode('ascii')}")
                continue

        return jsonify(email_list)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ---------------------------
# Debug Dashboard Route
# ---------------------------
@app.route("/debug")
def debug_dashboard():
    """Show recent prediction logs in a browser table."""
    html = """
    <html>
    <head>
        <title>PhishHook Debug Dashboard</title>
        <style>
            body { font-family: Arial, sans-serif; background: #1a1a1a; color: #e0e0e0; padding: 20px; }
            table { width: 100%; border-collapse: collapse; margin-top: 20px; }
            th, td { border: 1px solid #444; padding: 8px 10px; text-align: left; }
            th { background: #333; }
            tr:nth-child(even) { background: #222; }
            .phishing { color: #ff4c4c; font-weight: bold; }
            .legit { color: #4cff4c; font-weight: bold; }
        </style>
    </head>
    <body>
        <h2>PhishHook Debug Dashboard</h2>
        <p>Shows the last 50 prediction logs with timestamps.</p>
        <table>
            <tr><th>Time</th><th>From</th><th>Subject</th><th>Probability</th><th>Prediction</th></tr>
    """
    for log in prediction_logs:
        css_class = "phishing" if log["prediction"] == "phishing" else "legit"
        html += f"<tr><td>{log['time']}</td><td>{log['from']}</td><td>{log['subject']}</td>"
        html += f"<td>{log['probability']:.3f}</td><td class='{css_class}'>{log['prediction']}</td></tr>"
    html += "</table></body></html>"
    return html
@app.route("/logout")
def logout():
    """Clear session and redirect to login."""
    session.pop('authenticated', None)
    if os.path.exists(TOKEN_FILE):
        try:
            os.remove(TOKEN_FILE)
        except:
            pass
    flash('You have been logged out.', 'success')
    return redirect(url_for('index'))

@app.route("/index_page")
def index_page():
    """Renders the main index.html page without forcing a redirect to the dashboard."""
    return render_template("index.html", credentials_exist=os.path.exists(CLIENT_SECRETS_FILE))

# ---------------------------
# Run Flask App
# ---------------------------
if __name__ == "__main__":
    os.environ["OAUTHLIB_INSECURE_TRANSPORT"] = "1"
    try:
        print(f"PhishHook running with threshold={threshold:.2f}")
    except UnicodeEncodeError:
        print(f"PhishHook running with threshold={threshold:.2f}")
    app.run(debug=True)
