# Google OAuth Setup Guide for PhishHook

This guide will walk you through setting up Google OAuth credentials to enable Gmail access for the PhishHook phishing detection platform.

## Prerequisites

- A Google account with Gmail access
- Google Cloud Project with appropriate APIs enabled

## Step-by-Step Setup

### 1. Create a Google Cloud Project

1. Go to [Google Cloud Console](https://console.cloud.google.com/)
2. Click on the project dropdown at the top
3. Click "New Project"
4. Enter a project name (e.g., "PhishHook-Gmail-Integration")
5. Click "Create"

### 2. Enable Gmail API

1. In your Google Cloud project, navigate to **APIs & Services** > **Library**
2. Search for "Gmail API"
3. Click on "Gmail API" and then click "Enable"
4. Wait for the API to be enabled (this may take a few moments)

### 3. Configure OAuth Consent Screen

1. Navigate to **APIs & Services** > **OAuth consent screen**
2. Choose **External** user type (for personal use)
3. Click "Create"
4. Fill in the required information:
   - **App name**: PhishHook
   - **User support email**: Your email address
   - **Developer contact email**: Your email address
5. Click "Save and Continue"
6. Skip the "Scopes" section (click "Save and Continue")
7. Skip the "Test users" section (click "Save and Continue")
8. Click "Back to Dashboard"

### 4. Create OAuth 2.0 Credentials

1. Navigate to **APIs & Services** > **Credentials**
2. Click **+ Create Credentials** > **OAuth client ID**
3. Select **Web application** as the application type
4. Fill in the required information:
   - **Name**: PhishHook Web Client
   - **Authorized redirect URIs**: 
     - `http://127.0.0.1:5000/callback` (for local development)
     - `http://localhost:5000/callback` (alternative local URL)
     - Add your production URL if deploying (e.g., `https://your-domain.com/callback`)
5. Click "Create"
6. **Important**: Download the JSON file that appears immediately after creation
7. Save this file as `credentials.json` in your PhishHook project directory

### 5. Configure PhishHook to Use Your Credentials

There are two ways to provide credentials to PhishHook:

#### Option 1: Upload via Web Interface (Recommended)

1. Start the PhishHook application:
   ```bash
   python app.py
   ```
2. Open your browser and navigate to `http://127.0.0.1:5000`
3. You'll see a file upload interface
4. Click "Choose File" and select your `credentials.json` file
5. Click "Upload Credentials"
6. Once uploaded, click "Sign in with Google"

#### Option 2: Manual Placement

1. Place your `credentials.json` file in the project root directory (`P:\PROJECTPHISHHOOK\`)
2. The application will automatically detect and use it
3. Restart the application if it's already running

### 6. Authorize Gmail Access

1. After uploading credentials, click "Sign in with Google"
2. You'll be redirected to Google's authorization page
3. Review the permissions requested (Gmail read-only access)
4. Click "Allow"
5. You'll be redirected back to PhishHook with your email dashboard

## Troubleshooting

### Common Issues and Solutions

#### "Invalid credentials file format"
- Ensure you downloaded the correct JSON file from Google Cloud Console
- The file should contain either `installed` or `web` keys
- Verify the file is not corrupted or modified

#### "Redirect URI mismatch"
- Ensure the redirect URI in Google Cloud Console matches exactly:
  - `http://127.0.0.1:5000/callback`
- Check for trailing slashes or protocol differences (http vs https)

#### "OAuth state missing"
- Clear your browser cookies for localhost
- Try the authorization process again
- Ensure your Flask secret key is set correctly

#### "API not enabled"
- Verify Gmail API is enabled in your Google Cloud project
- Check that you're using the correct project

#### "Token expired"
- The application should automatically refresh tokens
- If issues persist, delete `token.json` and re-authorize

## Security Best Practices

1. **Never commit credentials.json to version control**
   - Add `credentials.json` to your `.gitignore` file
   - Add `token.json` to your `.gitignore` file

2. **Use environment variables for production**
   ```bash
   export FLASK_SECRET_KEY="your-secret-key"
   export OAUTH_REDIRECT_URI="https://your-domain.com/callback"
   ```

3. **Limit API access**
   - Only enable APIs you need (Gmail API)
   - Use read-only scopes when possible

4. **Regular security reviews**
   - Periodically review your Google Cloud Console
   - Revoke unused credentials
   - Monitor API usage

## Production Deployment

For production deployment, you'll need to:

1. **Update redirect URIs** in Google Cloud Console to your production domain
2. **Set environment variables** for Flask secret key and redirect URI
3. **Use HTTPS** for all OAuth redirects
4. **Implement proper session management**
5. **Add rate limiting** to prevent abuse

## Additional Resources

- [Google OAuth 2.0 Documentation](https://developers.google.com/identity/protocols/oauth2)
- [Gmail API Documentation](https://developers.google.com/gmail/api)
- [Google Cloud Console](https://console.cloud.google.com/)

## Support

If you encounter issues not covered in this guide:
1. Check the application logs for detailed error messages
2. Verify your Google Cloud Console settings
3. Ensure all required APIs are enabled
4. Review the OAuth consent screen configuration
