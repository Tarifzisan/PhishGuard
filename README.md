# 🛡️ PhishGuard — URL Security Analyzer

**PhishGuard** is a web-based URL security analysis tool designed to identify potentially malicious and suspicious URLs using a combination of custom security analysis and VirusTotal intelligence.

It analyzes multiple URL and domain-level security signals to help users understand potential phishing and malicious website risks through a simple, user-friendly dashboard.

\<p align="center">   \<a href="[https://phishguard-qvik.onrender.com](https://phishguard-qvik.onrender.com)">     \<img src="[https://img.shields.io/badge/Live%20Demo-PhishGuard-brightgreen?style=for-the-badge&logo=render](https://img.shields.io/badge/Live%20Demo-PhishGuard-brightgreen?style=for-the-badge\&logo=render)" alt="Live Demo">   \</a>   \<img src="[https://img.shields.io/badge/Python-3.14%2B-blue?style=for-the-badge&logo=python](https://img.shields.io/badge/Python-3.14%2B-blue?style=for-the-badge\&logo=python)" alt="Python">   \<img src="[https://img.shields.io/badge/Flask-3.1-black?style=for-the-badge&logo=flask](https://img.shields.io/badge/Flask-3.1-black?style=for-the-badge\&logo=flask)" alt="Flask">   \<img src="[https://img.shields.io/badge/Tests-218%20Passed-success?style=for-the-badge](https://img.shields.io/badge/Tests-218%20Passed-success?style=for-the-badge)" alt="Tests Passed"> \</p>

---

## 🌐 Live Demo

**Try PhishGuard:** [https://phishguard-qvik.onrender.com](https://phishguard-qvik.onrender.com)

> Note: The live application is hosted on Render's free instance, which may take some time to wake up after inactivity.

## ✨ Features

- **Custom URL Analysis:** Evaluates URL characteristics and suspicious patterns using a custom analysis engine.
- **VirusTotal Integration:** Integrates VirusTotal API to retrieve URL threat intelligence when an API key is configured.
- **DNS Analysis:** Performs DNS lookups to gather domain-related information.
- **SSL/TLS Certificate Analysis:** Checks SSL certificate signals to help identify potential security concerns.
- **Risk Assessment:** Combines multiple security signals to generate an overall URL risk assessment.
- **Scan History:** Maintains scan history using hostname, score, and timestamp without storing complete URLs.
- **PDF Report Generation:** Generates downloadable PDF reports containing scan results.
- **Parallel Analysis:** Performs independent analysis tasks concurrently to improve responsiveness.
- **Caching:** Uses caching to reduce repeated analysis operations.
- **Security Headers:** Implements browser security headers to improve application security.

## 🛠️ Technology Stack

| Category            | Technologies          |
| ------------------- | --------------------- |
| Language            | Python                |
| Backend             | Flask                 |
| Frontend            | HTML, CSS, JavaScript |
| Threat Intelligence | VirusTotal API        |
| DNS Analysis        | dnspython             |
| SSL Analysis        | Python SSL            |
| HTTP Requests       | Requests              |
| PDF Generation      | ReportLab             |
| Domain Extraction   | tldextract            |
| Testing             | pytest                |
| Production Server   | Gunicorn              |
| Deployment          | Render                |
| Version Control     | Git & GitHub          |

## 📸 Application Preview

\<!-- Add application screenshots here -->

| Homepage                | Scan Results               |
| ----------------------- | -------------------------- |
| Add homepage screenshot | Add scan result screenshot |

| Scan History           | PDF Report                |
| ---------------------- | ------------------------- |
| Add history screenshot | Add PDF report screenshot |

## ⚙️ Installation & Setup

### 1. Clone the Repository

```bash
git clone https://github.com/Tarifzisan/PhishGuard.git
cd PhishGuard
```

### 2. Create a Virtual Environment

**Windows:**

```bash
python -m venv venv
venv\Scripts\activate
```

**Linux / macOS:**

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure Environment Variables

Create a `.env` file in the project root:

```env
FLASK_DEBUG=1

VIRUSTOTAL_API_KEY=
VIRUSTOTAL_RATE_LIMIT_PER_MIN=4

PHISHGUARD_HISTORY=1
```

Add your VirusTotal API key if you want to enable VirusTotal integration.

Get an API key from:

[https://www.virustotal.com/](https://www.virustotal.com/)

**Security Notice:** Never commit your `.env` file or expose your API key publicly.

### 5. Run the Application

```bash
python app.py
```

Open your browser and visit:

```text
http://127.0.0.1:5000
```

## 🧪 Running Tests

PhishGuard includes an automated test suite.

Run all tests:

```bash
pytest -q
```

**Current Test Results:**

- 218 tests passed
- 0 failed
- Execution time: 3.92 seconds

## 📁 Project Structure

```text
PhishGuard/
│
├── app.py
├── config.py
├── conftest.py
├── requirements.txt
├── README.md
├── .env.example
├── .gitignore
│
├── modules/
│   ├── __init__.py
│   ├── analyzer.py
│   ├── cache.py
│   ├── dns_lookup.py
│   ├── history.py
│   ├── report.py
│   ├── ssl_checker.py
│   └── virustotal.py
│
├── reports/
│
├── static/
│   ├── css/
│   ├── images/
│   └── js/
│
├── templates/
│   ├── index.html
│   ├── result.html
│   └── history.html
│
└── tests/
    ├── test_analyzer.py
    ├── test_app_history.py
    ├── test_app_parallel.py
    ├── test_app_report.py
    ├── test_history.py
    ├── test_performance.py
    ├── test_report.py
    └── test_virustotal.py
```

## 🚀 Deployment

PhishGuard is deployed using Render.

Live URL:

[https://phishguard-qvik.onrender.com](https://phishguard-qvik.onrender.com)

The application uses Gunicorn as its production WSGI server.

## 🔐 Disclaimer

PhishGuard is intended for educational purposes, cybersecurity awareness, and defensive security analysis.

- Risk assessments are indicative and should not be treated as definitive security verdicts.
- VirusTotal results depend on API availability and the configured API key.
- A clean scan does not guarantee that a URL is safe.
- Only analyze URLs that you are authorized to investigate.
- Do not rely solely on PhishGuard for security-critical decisions.

## 👨‍💻 Author

**Tarif Bin Belal (Zisan)**

Cybersecurity Enthusiast | CTF Player | CSE Student

- GitHub: [https://github.com/Tarifzisan](https://github.com/Tarifzisan)
- LinkedIn: [https://www.linkedin.com/in/tarif-bin-belal-zisan-a32646329/](https://www.linkedin.com/in/tarif-bin-belal-zisan-a32646329/)
- Medium: [https://medium.com/@jisantarif55](https://medium.com/@jisantarif55)

---

\<p align="center">
&#x20; \<b>Built with curiosity and a passion for cybersecurity. 🛡️\</b>
\</p>
