# PhishHook - Gmail Phishing Detection Platform

A professional Gmail-integrated phishing detection platform that uses machine learning to analyze your emails and identify potential phishing threats.

## Features

- **Advanced Machine Learning**: Uses trained models to detect phishing emails with high accuracy
- **Gmail Integration**: Seamless OAuth 2.0 authentication with Google
- **Professional UI/UX**: Modern, responsive interface built with Tailwind CSS
- **Real-time Analysis**: Analyzes emails on-demand with batch processing for performance
- **Credentials Upload**: Secure web interface for uploading Google OAuth credentials
- **Performance Optimized**: Caching and batch processing for faster email analysis
- **Comprehensive Error Handling**: Robust error management with user-friendly messages

## Technology Stack

- **Backend**: Flask (Python)
- **Machine Learning**: scikit-learn, pandas, numpy
- **Gmail API**: Google API Client Library
- **Frontend**: Tailwind CSS, Inter font
- **Caching**: Flask-Caching
- **Data Processing**: SMOTE for imbalanced datasets

## Prerequisites

- Python 3.10 or higher
- Google Cloud Project with Gmail API enabled
- Google OAuth 2.0 credentials

## Installation

### 1. Clone the Repository

```bash
git clone <repository-url>
cd PROJECTPHISHHOOK
```

### 2. Create Virtual Environment

```bash
python -m venv venv
# Windows:
venv\Scripts\activate
# macOS/Linux:
source venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

## Setup

### 1. Train the Machine Learning Model

```bash
python train_model.py
```

This will:
- Load the email dataset from `emails.csv`
- Train both Logistic Regression and Random Forest models
- Select the best performing model
- Save the model, vectorizer, and threshold to the `model/` directory
- Generate performance metrics and confusion matrix

### 2. Configure Google OAuth

Follow the comprehensive guide in [OAUTH_SETUP_GUIDE.md](OAUTH_SETUP_GUIDE.md) to:

1. Create a Google Cloud Project
2. Enable the Gmail API
3. Configure OAuth consent screen
4. Create OAuth 2.0 credentials
5. Download the credentials JSON file

### 3. Upload Credentials

You have two options:

**Option A: Web Interface (Recommended)**
1. Start the application: `python app.py`
2. Open `http://127.0.0.1:5000` in your browser
3. Upload your `credentials.json` file through the web interface

**Option B: Manual Placement**
1. Place `credentials.json` in the project root directory
2. The application will automatically detect it

## Running the Application

### Development Mode

```bash
# Set Flask secret key (Windows)
set FLASK_SECRET_KEY=your-secret-key

# Set Flask secret key (macOS/Linux)
export FLASK_SECRET_KEY=your-secret-key

# Run the application
python app.py
```

The application will start on `http://127.0.0.1:5000`

### Production Mode

For production deployment, consider:
- Using a production WSGI server (Gunicorn, uWSGI)
- Setting up proper environment variables
- Configuring HTTPS
- Implementing proper session management
- Adding rate limiting

## Usage

### 1. Authorize Gmail Access

1. Open the application in your browser
2. Click "Sign in with Google"
3. Grant permission to read your Gmail
4. You'll be redirected to the email dashboard

### 2. View Email Analysis

The dashboard displays:
- **Date**: When the email was received
- **From**: Sender email address
- **Subject**: Email subject line
- **Probability**: Phishing probability score (0-1)
- **Prediction**: Classification (Phishing/Legitimate)

### 3. Understanding Results

- **Red highlight**: High probability of phishing
- **Green highlight**: Likely legitimate
- **Gray highlight**: Unable to classify (model error)

## API Endpoints

- `GET /` - Landing page with authorization
- `POST /upload_credentials` - Upload Google OAuth credentials JSON
- `GET /authorize` - Start OAuth authorization flow
- `GET /callback` - OAuth callback handler
- `GET /emails` - Email dashboard with analysis (last 50 emails)
- `GET /api/emails` - JSON API for email analysis (last 5 emails)
- `GET /debug` - Debug dashboard with prediction logs
- `GET /index_page` - Render index page without redirect

## Project Structure

```
PROJECTPHISHHOOK/
├── app.py                      # Main Flask application
├── train_model.py             # Model training script
├── requirements.txt            # Python dependencies
├── credentials.json            # Google OAuth credentials (not in git)
├── token.json                  # OAuth token (not in git)
├── emails.csv                  # Training dataset
├── OAUTH_SETUP_GUIDE.md        # OAuth setup instructions
├── README.md                  # This file
├── .gitignore                 # Git ignore rules
├── model/                     # Trained model directory
│   ├── phishing_model.pkl     # Trained ML model
│   ├── vectorizer.pkl         # TF-IDF vectorizer
│   ├── threshold.txt          # Classification threshold
│   ├── metrics.json           # Model performance metrics
│   ├── confusion_matrix.png   # Confusion matrix visualization
│   └── predictions.json       # Sample predictions
└── templates/                 # HTML templates
    ├── index.html            # Landing page
    └── emails.html           # Email dashboard
```

## Security Considerations

- **Never commit** `credentials.json` or `token.json` to version control
- Use strong Flask secret keys in production
- Implement proper session management
- Use HTTPS in production environments
- Regularly review and update dependencies
- Monitor API usage for unusual activity

## Performance Optimizations

The application includes several performance optimizations:

1. **Caching**: Gmail service credentials are cached for 5 minutes
2. **Batch Processing**: Emails are processed in batches for faster ML predictions
3. **LRU Cache**: Email predictions are cached to avoid redundant processing
4. **Metadata Fetching**: Uses Gmail metadata API when possible to reduce bandwidth

## Troubleshooting

### Common Issues

**"Model not found or failed to load"**
- Ensure you've run `python train_model.py`
- Check that the `model/` directory contains the required files

**"Credentials file not found"**
- Upload your credentials through the web interface
- Or place `credentials.json` in the project root

**"OAuth callback failed"**
- Verify your redirect URI matches in Google Cloud Console
- Check that your Flask secret key is set
- Clear browser cookies and try again

**"API not enabled"**
- Ensure Gmail API is enabled in your Google Cloud project
- Verify you're using the correct project

## Model Performance

The model is trained using:
- **TF-IDF Vectorization**: Text feature extraction
- **SMOTE**: Handling imbalanced datasets
- **Model Selection**: Automatically chooses between Logistic Regression and Random Forest
- **Threshold Optimization**: Uses ROC curve to find optimal classification threshold

Typical performance metrics:
- Accuracy: >90%
- ROC-AUC: >0.95
- Precision/Recall: Balanced for phishing detection

## Contributing

Contributions are welcome! Please:
1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Submit a pull request

## License

This project is provided as-is for educational and research purposes.

## Disclaimer

This tool is for educational purposes and should not be solely relied upon for security decisions. Always exercise caution with suspicious emails and verify through alternative channels.

## Support

For detailed OAuth setup instructions, see [OAUTH_SETUP_GUIDE.md](OAUTH_SETUP_GUIDE.md)

For issues or questions:
1. Check the troubleshooting section
2. Review the OAuth setup guide
3. Check application logs for detailed error messages
