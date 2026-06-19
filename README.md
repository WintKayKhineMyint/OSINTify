# ONISTify - OSINT Domain Scanner

This project is for learning and demonstration purposes only—it does not hack, exploit, brute force, or bypass any systems.

ONISTify is a Flask-based OSINT dashboard that checks a domain's public exposure. It collects WHOIS, DNS, subdomain, IP, SSL/TLS, security header, port, and email security information. Then it calculates a simple exposure score and shows key findings. The score is only an exposure estimate, not proof that the website can be hacked.


## Features

- **WHOIS Lookup**: Domain registration details and registrar information
- **DNS Resolution**: Nameservers and domain IP addresses
- **IP Information**: Hosting provider and IP geolocation
- **Subdomain Discovery**: Using Certificate Transparency, HackerTarget, Anubis, and common DNS guessing
- **Port Scanning**: Open ports and services (with `nmap` or Python fallback)
- **SSL/TLS Certificate Check**: Certificate validity and expiration dates
- **Security Headers**: Checks for HSTS, CSP, and other protective headers
- **Email Security**: SPF and DMARC record validation
- **Risk Score**: 0-100 public exposure score based on multiple factors

## Project Files

| File | Description |
| --- | --- |
| `app.py` | Flask backend with OSINT scanning logic |
| `osint_dashboard.html` | Dashboard UI |
| `style.css` | Dark theme styling |
| `script.js` | Frontend interactions and API calls |
| `requirements.txt` | Python dependencies |

## Installation

Create and activate a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

Start the Flask server:

```bash
python3 app.py
```

Open your browser and go to:

```
http://localhost:8000
```

Enter a domain (e.g., `example.com`) and click **Scan**.

## Port Risk Classification

- High - These ports grant direct administrative access, control core operating systems, expose database engines, or transmit passwords in cleartext. 
- Medium - These ports host development environments, secure remote logins, or specialized services. They face constant automated scanning and require strong passwords, security keys, or strict IP whitelisting.
- Low - These are standard, public-facing internet services. They are intentionally designed to be open to the world, provided the underlying software is kept updated.


## Risk Score

The 0-100 score represents public exposure based on:
- Domain age
- Number of subdomains
- SSL/TLS configuration
- Open ports
- Email security records

A higher score indicates more visible public signals, not necessarily a vulnerability.

## Limitations

- This is an OSINT scanner designed for educational purposes
- It does not test exploits or perform intrusive scanning
- Subdomain discovery may miss private DNS records or recently created domains
- Port scanning requires `nmap` for full port range; falls back to common ports if unavailable
- Results are based on publicly available data and may be incomplete or outdated
- All data is collected passively from public sources

## Conclusion

ONISTify successfully demonstrates how OSINT techniques can be combined into a single web-based dashboard. The application collects information related to WHOIS records, DNS configuration, IP data, subdomains, SSL/TLS certificates, security headers, open ports, and email security records.

The project achieved its goal of providing a simple and user-friendly tool for understanding domain exposure using only publicly available information. While the system does not perform vulnerability testing, it serves as a useful educational platform for learning OSINT concepts and web application development using Flask.



