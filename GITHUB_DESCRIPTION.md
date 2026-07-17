PhishHook - Gmail Phishing Detection Platform

A professional Gmail-integrated phishing detection platform using machine learning to analyze emails and identify potential phishing threats with high accuracy.

Features:
- Advanced ML detection with TF-IDF vectorization and SMOTE
- Seamless Gmail OAuth 2.0 integration
- Modern black and blue gradient glassmorphic UI with Tailwind CSS
- Real-time email analysis with batch processing
- Secure credentials upload and session-based authentication
- Performance optimized with caching

Tech Stack: Flask, scikit-learn, Gmail API, Tailwind CSS

Quick Start:
1. Install dependencies: pip install -r requirements.txt
2. Train model: python train_model.py
3. Configure Google OAuth (see OAUTH_SETUP_GUIDE.md)
4. Run: python app.py
5. Open http://127.0.0.1:5000

Security: OAuth credentials never committed, session-based authentication, read-only Gmail access.

Educational/research purposes only.
