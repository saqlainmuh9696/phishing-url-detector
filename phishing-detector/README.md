# Phishing URL Detector

## Overview
A Flask-based web application that analyzes URLs using heuristic techniques to detect potential phishing links.

## How it Works
- Extracts URL-based features (length, symbols, structure)
- Attempts domain-based checks (e.g., WHOIS)
- Assigns a risk score and classification

## Current Issues
- False negatives on some phishing URLs
- WHOIS lookup failures
- Limited detection due to heuristic approach

## Future Improvements
- Integration with Google Safe Browsing API
- Machine learning-based detection
- Improved feature engineering

## How to Run
1. Clone the repo
2. Install dependencies:
   pip install -r requirements.txt
3. Run:
   python app.py