from flask import Flask, render_template, request
import re
from urllib.parse import urlparse
import ipaddress

app = Flask(__name__)

# Rule-based detection system
class URLAnalyzer:
    def __init__(self):
        # Detection rules with weights
        self.rules = {
            'length_check': {'weight': 10, 'threshold': 75},
            'ip_address_check': {'weight': 25, 'threshold': None},
            'suspicious_keywords': {'weight': 30, 'threshold': None},
            'url_shortener': {'weight': 15, 'threshold': None},
            'http_check': {'weight': 20, 'threshold': None},
            'excessive_subdomains': {'weight': 20, 'threshold': 3},
            'special_characters': {'weight': 15, 'threshold': 5},
            'suspicious_tld': {'weight': 25, 'threshold': None},
            'port_check': {'weight': 20, 'threshold': None},
            'path_obfuscation': {'weight': 25, 'threshold': None},
        }
        
        # Phishing keywords
        self.phishing_keywords = [
            'login', 'signin', 'account', 'verify', 'secure', 'update',
            'banking', 'paypal', 'amazon', 'apple', 'microsoft', 'google',
            'password', 'confirm', 'suspend', 'verify', 'wallet', 'credential'
        ]
        
        # URL shortener domains
        self.url_shorteners = [
            'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 
            'is.gd', 'buff.ly', 'adf.ly', 'short.link', 'tiny.cc'
        ]
        
        # Suspicious TLDs
        self.suspicious_tlds = [
            '.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.work',
            '.click', '.link', '.download', '.zip', '.review', '.country',
            '.kim', '.cricket', '.science', '.work', '.party'
        ]
    
    def analyze(self, url):
        """Main analysis function"""
        triggered_rules = []
        risk_score = 0
        threat_categories = set()
        
        # Rule 1: URL Length Check
        if len(url) > self.rules['length_check']['threshold']:
            triggered_rules.append({
                'name': 'Excessive URL Length',
                'description': f'URL is {len(url)} characters long (threshold: {self.rules["length_check"]["threshold"]})',
                'severity': 'Low'
            })
            risk_score += self.rules['length_check']['weight']
            threat_categories.add('URL Obfuscation')
        
        # Rule 2: IP Address Check
        if self._contains_ip_address(url):
            triggered_rules.append({
                'name': 'IP Address in URL',
                'description': 'URL contains an IP address instead of a domain name',
                'severity': 'High'
            })
            risk_score += self.rules['ip_address_check']['weight']
            threat_categories.add('Phishing')
            threat_categories.add('Spoofing')
        
        # Rule 3: Suspicious Keywords
        found_keywords = self._check_phishing_keywords(url)
        if found_keywords:
            triggered_rules.append({
                'name': 'Phishing Keywords Detected',
                'description': f'Found suspicious keywords: {", ".join(found_keywords)}',
                'severity': 'High'
            })
            risk_score += self.rules['suspicious_keywords']['weight']
            threat_categories.add('Phishing')
        
        # Rule 4: URL Shortener Check
        if self._is_url_shortener(url):
            triggered_rules.append({
                'name': 'URL Shortener Service',
                'description': 'URL uses a shortening service which can hide malicious destinations',
                'severity': 'Medium'
            })
            risk_score += self.rules['url_shortener']['weight']
            threat_categories.add('URL Obfuscation')
        
        # Rule 5: HTTP vs HTTPS Check
        if url.lower().startswith('http://'):
            triggered_rules.append({
                'name': 'Insecure Protocol (HTTP)',
                'description': 'URL uses unencrypted HTTP instead of HTTPS',
                'severity': 'Medium'
            })
            risk_score += self.rules['http_check']['weight']
            threat_categories.add('Transport Layer Risk')
        
        # Rule 6: Excessive Subdomains
        subdomain_count = self._count_subdomains(url)
        if subdomain_count > self.rules['excessive_subdomains']['threshold']:
            triggered_rules.append({
                'name': 'Excessive Subdomains',
                'description': f'URL has {subdomain_count} subdomains (threshold: {self.rules["excessive_subdomains"]["threshold"]})',
                'severity': 'Medium'
            })
            risk_score += self.rules['excessive_subdomains']['weight']
            threat_categories.add('Spoofing')
        
        # Rule 7: Special Characters
        special_char_count = self._count_special_characters(url)
        if special_char_count > self.rules['special_characters']['threshold']:
            triggered_rules.append({
                'name': 'Excessive Special Characters',
                'description': f'URL contains {special_char_count} special characters (@, -, _, etc.)',
                'severity': 'Low'
            })
            risk_score += self.rules['special_characters']['weight']
            threat_categories.add('URL Obfuscation')
        
        # Rule 8: Suspicious TLD
        if self._has_suspicious_tld(url):
            triggered_rules.append({
                'name': 'Suspicious Top-Level Domain',
                'description': 'URL uses a TLD commonly associated with malicious sites',
                'severity': 'High'
            })
            risk_score += self.rules['suspicious_tld']['weight']
            threat_categories.add('Phishing')
            threat_categories.add('Malware Hosting')
        
        # Rule 9: Non-standard Port
        if self._has_suspicious_port(url):
            triggered_rules.append({
                'name': 'Non-Standard Port',
                'description': 'URL uses a non-standard port which may indicate malicious activity',
                'severity': 'Medium'
            })
            risk_score += self.rules['port_check']['weight']
            threat_categories.add('Malware Hosting')
        
        # Rule 10: Path Obfuscation
        if self._has_path_obfuscation(url):
            triggered_rules.append({
                'name': 'Path Obfuscation Detected',
                'description': 'URL path contains encoded or obfuscated characters',
                'severity': 'High'
            })
            risk_score += self.rules['path_obfuscation']['weight']
            threat_categories.add('URL Obfuscation')
            threat_categories.add('Phishing')
        
        # Determine risk level
        risk_level = self._calculate_risk_level(risk_score)
        
        return {
            'url': url,
            'risk_score': risk_score,
            'risk_level': risk_level,
            'triggered_rules': triggered_rules,
            'threat_categories': list(threat_categories) if threat_categories else ['None Detected']
        }
    
    def _contains_ip_address(self, url):
        """Check if URL contains an IP address"""
        try:
            parsed = urlparse(url)
            hostname = parsed.netloc.split(':')[0]  # Remove port if present
            ipaddress.ip_address(hostname)
            return True
        except:
            # Check for IP patterns in the URL
            ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
            return bool(re.search(ip_pattern, url))
    
    def _check_phishing_keywords(self, url):
        """Check for phishing-related keywords"""
        url_lower = url.lower()
        found = [kw for kw in self.phishing_keywords if kw in url_lower]
        return found
    
    def _is_url_shortener(self, url):
        """Check if URL uses a shortening service"""
        url_lower = url.lower()
        return any(shortener in url_lower for shortener in self.url_shorteners)
    
    def _count_subdomains(self, url):
        """Count the number of subdomains"""
        try:
            parsed = urlparse(url)
            hostname = parsed.netloc.split(':')[0]
            # Remove common prefixes
            hostname = re.sub(r'^www\.', '', hostname)
            parts = hostname.split('.')
            # Domain typically has 2 parts (domain.tld), more means subdomains
            return max(0, len(parts) - 2)
        except:
            return 0
    
    def _count_special_characters(self, url):
        """Count special characters that might indicate obfuscation"""
        special_chars = '@-_~%'
        return sum(url.count(char) for char in special_chars)
    
    def _has_suspicious_tld(self, url):
        """Check for suspicious top-level domains"""
        url_lower = url.lower()
        return any(url_lower.endswith(tld) for tld in self.suspicious_tlds)
    
    def _has_suspicious_port(self, url):
        """Check for non-standard ports"""
        try:
            parsed = urlparse(url)
            if ':' in parsed.netloc:
                port = int(parsed.netloc.split(':')[1])
                # Standard ports: 80 (HTTP), 443 (HTTPS)
                return port not in [80, 443]
        except:
            pass
        return False
    
    def _has_path_obfuscation(self, url):
        """Check for encoded or obfuscated path elements"""
        # Check for URL encoding beyond normal usage
        encoded_pattern = r'%[0-9A-Fa-f]{2}'
        encoded_count = len(re.findall(encoded_pattern, url))
        
        # Check for excessive slashes or redirects
        double_slash = url.count('//')
        
        return encoded_count > 3 or double_slash > 1
    
    def _calculate_risk_level(self, score):
        """Map risk score to risk level"""
        if score >= 80:
            return 'Dangerous'
        elif score >= 40:
            return 'Suspicious'
        else:
            return 'Safe'


# Initialize analyzer
analyzer = URLAnalyzer()

@app.route('/', methods=['GET', 'POST'])
def index():
    """Render the main page and handle form submission"""
    result = None
    error = None
    
    if request.method == 'POST':
        url = request.form.get('url', '').strip()
        
        if not url:
            error = 'Please provide a URL to analyze'
        else:
            # Perform analysis
            result = analyzer.analyze(url)
    
    return render_template('index.html', result=result, error=error)

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)