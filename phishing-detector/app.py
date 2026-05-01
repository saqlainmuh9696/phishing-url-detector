from flask import Flask,render_template, request, jsonify
from flask_cors import CORS
from urllib.parse import urlparse
import re
import socket
import ssl
import whois
from datetime import datetime, timedelta
import certifi

app = Flask(__name__)
CORS(app)

class URLAnalyzer:
    """
    Comprehensive URL analyzer for phishing detection.
    Performs multiple security checks and returns risk scores.
    """
    
    # Phishing-related keywords
    PHISHING_KEYWORDS = [
        "login", "verify", "update", "bank", "free", "secure",
        "account", "confirm", "password", "signin", "paypal",
        "amazon", "apple", "microsoft", "google", "validation",
        "alert", "urgent", "action", "click", "act", "now"
    ]
    
    # Common brand names for subdomain mimicking
    BRAND_NAMES = [
        "paypal", "amazon", "apple", "microsoft", "google", "facebook",
        "bank", "chase", "wellsfargo", "citibank", "discover"
    ]
    @app.route("/")
    def home():
        return render_template("index.html")
    
    def __init__(self, url):
        """Initialize with URL and basic validation"""
        self.url = url.strip()
        self.risk_score = 0
        self.reasons = []
        self.parsed_url = None
        
    def analyze(self):
        """Main analysis method - orchestrates all checks"""
        try:
            # 1. Validate and parse URL
            if not self._validate_url_format():
                return {"risk_score": 100, "reasons": ["Invalid URL format"]}
            
            # 2. Run all security checks
            self._check_url_structure()
            self._check_domain_age()
            self._check_https_ssl()
            self._check_phishing_keywords()
            self._check_subdomain_mimicking()
            
            # 3. Cap score at 100
            self.risk_score = min(self.risk_score, 100)
            
            return {
                "risk_score": self.risk_score,
                "reasons": self.reasons if self.reasons else ["No suspicious indicators found"]
            }
        except Exception as e:
            return {
                "risk_score": 50,
                "reasons": [f"Analysis error: {str(e)}"]
            }
    
    def _validate_url_format(self):
        """Validate URL format and parse components"""
        try:
            # Add scheme if missing
            if not self.url.startswith(('http://', 'https://')):
                self.url = 'https://' + self.url
            
            self.parsed_url = urlparse(self.url)
            
            # Check if URL has netloc (domain/IP)
            if not self.parsed_url.netloc:
                return False
            
            return True
        except Exception:
            return False
    
    def _check_url_structure(self):
        """Check for suspicious URL structures"""
        # 1. Check for '@' symbol (can be used to hide domain)
        if '@' in self.url:
            self.risk_score += 20
            self.reasons.append("URL contains '@' symbol - commonly used in phishing attacks")
        
        # 2. Check for multiple '//' (suspicious redirection)
        if self.url.count('//') > 1:
            self.risk_score += 15
            self.reasons.append("URL contains multiple '//' - suspicious redirection pattern")
        
        # 3. Check URL length (longer URLs can hide malicious intent)
        if len(self.url) > 150:
            self.risk_score += 10
            self.reasons.append(f"Unusually long URL ({len(self.url)} characters)")
        
        # 4. Check for excessive hyphens (domain mimicking)
        domain = self.parsed_url.netloc.replace('www.', '')
        if domain.count('-') > 3:
            self.risk_score += 10
            self.reasons.append("Domain contains excessive hyphens - potential domain mimicking")
        
        # 5. Check if IP address is used instead of domain
        if self._is_ip_address(self.parsed_url.netloc):
            self.risk_score += 20
            self.reasons.append("Website uses IP address instead of domain - highly suspicious")
    
    def _is_ip_address(self, netloc):
        """Check if netloc is an IP address instead of domain"""
        # Remove port if present
        host = netloc.split(':')[0]
        
        # IPv4 pattern
        ipv4_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        if re.match(ipv4_pattern, host):
            # Verify it's a valid IPv4
            try:
                parts = [int(x) for x in host.split('.')]
                if all(0 <= part <= 255 for part in parts):
                    return True
            except:
                pass
        
        # IPv6 pattern (basic)
        if ':' in host:
            return True
        
        return False
    
    def _check_domain_age(self):
        """Check domain age using WHOIS data"""
        try:
            domain = self.parsed_url.netloc.replace('www.', '')
            
            # Remove port if present
            if ':' in domain:
                domain = domain.split(':')[0]
            
            # Skip localhost and private IPs
            if domain in ['localhost'] or self._is_ip_address(domain):
                return
            
            # Query WHOIS
            domain_info = whois.whois(domain)
            
            if domain_info.creation_date:
                # Handle both datetime and list of datetime
                creation_date = domain_info.creation_date
                if isinstance(creation_date, list):
                    creation_date = creation_date[0]
                
                # Calculate domain age
                age_days = (datetime.now() - creation_date.replace(tzinfo=None)).days
                
                if age_days < 7:
                    self.risk_score += 30
                    self.reasons.append(f"Very new domain (created {age_days} days ago)")
                elif age_days < 30:
                    self.risk_score += 20
                    self.reasons.append(f"Relatively new domain (created {age_days} days ago)")
                elif age_days < 90:
                    self.risk_score += 10
                    self.reasons.append(f"Domain is moderately new (created {age_days} days ago)")
        
        except Exception as e:
            # WHOIS lookup failed - assign minor risk
            self.risk_score += 5
            self.reasons.append("Could not verify domain age (WHOIS lookup failed)")
    
    def _check_https_ssl(self):
        """Check for HTTPS usage and SSL certificate validity"""
        # 1. Check if HTTP (not HTTPS)
        if self.parsed_url.scheme == 'http':
            self.risk_score += 25
            self.reasons.append("Website does not use HTTPS (insecure connection)")
        
        # 2. Try to verify SSL certificate for HTTPS URLs
        if self.parsed_url.scheme == 'https':
            try:
                netloc = self.parsed_url.netloc.split(':')[0]
                
                # Create SSL context
                context = ssl.create_default_context()
                context.check_hostname = True
                context.verify_mode = ssl.CERT_REQUIRED
                context.load_verify_locations(certifi.where())
                
                # Try to connect
                with socket.create_connection((netloc, 443), timeout=5) as sock:
                    with context.wrap_socket(sock, server_hostname=netloc) as ssock:
                        cert = ssock.getpeercert()
                        
                        # Check certificate validity
                        if not cert:
                            self.risk_score += 15
                            self.reasons.append("SSL certificate could not be verified")
            
            except Exception as e:
                self.risk_score += 15
                self.reasons.append("SSL certificate validation failed - connection issue")
    
    def _check_phishing_keywords(self):
        """Detect phishing keywords in URL"""
        url_lower = self.url.lower()
        found_keywords = []
        
        for keyword in self.PHISHING_KEYWORDS:
            if keyword in url_lower:
                found_keywords.append(keyword)
        
        if found_keywords:
            self.risk_score += 20
            keywords_str = ", ".join(found_keywords)
            self.reasons.append(f"URL contains suspicious keywords: {keywords_str}")
    
    def _check_subdomain_mimicking(self):
        """Detect misleading subdomains (e.g., paypal.secure-login.xyz)"""
        netloc = self.parsed_url.netloc.replace('www.', '')
        
        # Get subdomain and domain parts
        parts = netloc.split('.')
        
        if len(parts) > 2:
            # Extract potential subdomain
            subdomains = '.'.join(parts[:-2])
            main_domain = parts[-2]
            
            # Check if brand name is in subdomain but not main domain
            for brand in self.BRAND_NAMES:
                if brand in subdomains.lower() and brand not in main_domain.lower():
                    self.risk_score += 15
                    self.reasons.append(
                        f"Misleading subdomain: '{brand}' appears in subdomain, "
                        f"not in main domain - potential domain spoofing"
                    )
                    break


@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({"status": "healthy"}), 200


@app.route('/check-url', methods=['POST'])
def check_url():
    """
    Main API endpoint for phishing URL analysis
    
    Request JSON: {"url": "https://example.com"}
    Response JSON: {"risk_score": 0-100, "reasons": [...]}
    """
    try:
        # Get URL from request
        data = request.get_json()
        
        if not data or 'url' not in data:
            return jsonify({"error": "URL is required"}), 400
        
        url = data['url'].strip()
        
        if not url:
            return jsonify({"error": "URL cannot be empty"}), 400
        
        # Analyze URL
        analyzer = URLAnalyzer(url)
        result = analyzer.analyze()
        
        return jsonify(result), 200
    
    except Exception as e:
        return jsonify({"error": f"Server error: {str(e)}"}), 500


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)