# 🛡️ PhishGuard — URL Security Analyzer

<p align="center">
  **A Smart URL Security Analysis Tool for Detecting Phishing and Malicious Websites**
</p>

PhishGuard is a web-based URL security analysis tool designed to identify potentially malicious and suspicious URLs using a combination of custom security analysis and VirusTotal threat intelligence.

It analyzes multiple URL and domain-level security signals to help users understand potential phishing and malicious website risks through a simple, user-friendly dashboard.

[![Live Demo](https://img.shields.io/badge/Live%20Demo-PhishGuard-brightgreen?style=for-the-badge&logo=render)](https://phishguard-qvik.onrender.com)
![Python](https://img.shields.io/badge/Python-3.14%2B-blue?style=for-the-badge&logo=python)
![Flask](https://img.shields.io/badge/Flask-3.1-black?style=for-the-badge&logo=flask)
![Tests](https://img.shields.io/badge/Tests-218%20Passed-success?style=for-the-badge&logo=pytest)

![Status](https://img.shields.io/badge/Status-Active-success?style=flat-square)
![Category](https://img.shields.io/badge/Category-Cybersecurity-red?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Web%20Application-blue?style=flat-square)
![Deployment](https://img.shields.io/badge/Deployment-Render-purple?style=flat-square&logo=render)

---

## 🌐 Live Demo

### 🚀 [OPEN PHISHGUARD — LIVE APPLICATION](https://phishguard-qvik.onrender.com)

**Production URL:** https://phishguard-qvik.onrender.com

> **Note:** The application is hosted on Render's free instance. It may take some time to wake up after a period of inactivity.

---

## 📖 About the Project

**PhishGuard** is a web-based URL security analysis tool designed to identify potentially malicious, suspicious, and phishing URLs.

It combines a custom URL analysis engine with VirusTotal threat intelligence to evaluate multiple URL and domain-level security signals.

The application provides a simple, user-friendly dashboard where users can:

- Submit URLs for security analysis.
- Review suspicious URL characteristics.
- Examine DNS and SSL/TLS security signals.
- Retrieve threat intelligence from VirusTotal.
- Understand potential security risks.
- View previous scan history.
- Download detailed PDF reports.

**Project Goal:** To make URL security analysis more accessible and help users improve their cybersecurity awareness.

---

## ✨ Key Features

| Feature | Description |
|:---|:---|
| 🔍 Custom URL Analysis | Evaluates URL characteristics and suspicious patterns using a custom analysis engine. |
| 🦠 VirusTotal Integration | Retrieves URL threat intelligence through the VirusTotal API when an API key is configured. |
| 🌐 DNS Analysis | Performs DNS lookups to gather domain-related information. |
| 🔒 SSL/TLS Analysis | Checks SSL certificate signals to identify potential security concerns. |
| ⚠️ Risk Assessment | Combines multiple security signals to generate an overall URL risk assessment. |
| 📋 Scan History | Maintains scan history using hostname, score, and timestamp without storing complete URLs. |
| 📄 PDF Reports | Generates downloadable PDF reports containing scan results. |
| ⚡ Parallel Analysis | Runs independent analysis tasks concurrently to improve responsiveness. |
| 🚀 Caching | Uses caching to reduce repeated analysis operations. |
| 🛡️ Security Headers | Implements browser security headers to improve application security. |

---

## 🛠️ Technology Stack

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-000000?style=for-the-badge&logo=flask&logoColor=white)
![HTML5](https://img.shields.io/badge/HTML5-E34F26?style=for-the-badge&logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-1572B6?style=for-the-badge&logo=css3&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)
![Git](https://img.shields.io/badge/Git-F05032?style=for-the-badge&logo=git&logoColor=white)
![GitHub](https://img.shields.io/badge/GitHub-181717?style=for-the-badge&logo=github&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black)

### Technology Details

| Category | Technologies |
|:---|:---|
| Programming Language | Python |
| Backend Framework | Flask |
| Frontend | HTML, CSS, JavaScript |
| Threat Intelligence | VirusTotal API |
| DNS Analysis | dnspython |
| SSL/TLS Analysis | Python SSL |
| HTTP Requests | Requests |
| PDF Generation | ReportLab |
| Domain Extraction | tldextract |
| Automated Testing | pytest |
| Production Server | Gunicorn |
| Deployment | Render |
| Version Control | Git & GitHub |

---

## 📸 Application Preview

### 🏠 Homepage

![PhishGuard Homepage](screenshots/homepage.png)

### 🔍 URL Scan Results

![PhishGuard Scan Results](screenshots/scan-results.png)

### 📋 Scan History

![PhishGuard Scan History](screenshots/history.png)

### 📄 PDF Report

![PhishGuard PDF Report](screenshots/pdf-report.png)

---

## ⚙️ Installation & Setup

Follow these steps to run PhishGuard locally.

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

Create a `.env` file in the root directory.

```env
FLASK_DEBUG=1

VIRUSTOTAL_API_KEY=
VIRUSTOTAL_RATE_LIMIT_PER_MIN=4

PHISHGUARD_HISTORY=1
```

To enable VirusTotal integration, add your API key:

```env
VIRUSTOTAL_API_KEY=your_virustotal_api_key
```

Get your API key from [VirusTotal](https://www.virustotal.com/).

> 🔐 **Security Notice:** Never commit your `.env` file or expose your API key publicly.

### 5. Run the Application

```bash
python app.py
```

Open your browser and navigate to:

```text
http://127.0.0.1:5000
```

---

## 🧪 Automated Testing

PhishGuard includes an automated test suite using **pytest** to verify application functionality and important components.

Run the complete test suite:

```bash
pytest -q
```

### 📊 Test Results

![Tests Passed](https://img.shields.io/badge/Tests-218%20Passed-success?style=for-the-badge&logo=pytest)

| Metric | Result |
|:---|:---:|
| Total Tests Passed | 218 |
| Failed Tests | 0 |
| Execution Time | 3.92 seconds |

**Latest Local Test Output:**

```text
218 passed in 3.92s
```

---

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
│   ├── analyzer_backup.py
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

---

## 🚀 Deployment

PhishGuard is deployed on **Render** using **Gunicorn** as its production WSGI server.

![Render](https://img.shields.io/badge/Hosted%20On-Render-purple?style=for-the-badge&logo=render)

| Configuration | Details |
|:---|:---|
| Hosting Platform | Render |
| Application Framework | Flask |
| Production Server | Gunicorn |
| Deployment Type | Web Application |
| Production URL | [PhishGuard Live](https://phishguard-qvik.onrender.com) |

---

## 🔐 Security Disclaimer

PhishGuard is intended for educational purposes, cybersecurity awareness, and defensive security analysis.

- Risk assessments are indicative and should not be treated as definitive security verdicts.
- VirusTotal results depend on API availability and the configured API key.
- A clean scan does not guarantee that a URL is safe.
- Only analyze URLs that you are authorized to investigate.
- Do not rely solely on PhishGuard for security-critical decisions.

---

## 👨‍💻 Author

### Tarif Bin Belal (Zisan)

**Cybersecurity Enthusiast | CTF Player | CSE Student**

[![GitHub](https://img.shields.io/badge/GitHub-Tarifzisan-181717?style=for-the-badge&logo=github)](https://github.com/Tarifzisan)

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Connect-0A66C2?style=for-the-badge&logo=linkedin)](https://www.linkedin.com/in/tarif-bin-belal-zisan-a32646329/)

[![Medium](https://img.shields.io/badge/Medium-Read%20Articles-000000?style=for-the-badge&logo=medium)](https://medium.com/@jisantarif55)

---

## ⭐ Support

If you find PhishGuard useful, consider giving this repository a star!

![GitHub Stars](https://img.shields.io/github/stars/Tarifzisan/PhishGuard?style=social)

**🛡️ Built with curiosity and a passion for cybersecurity.**

**© 2026 Tarif Bin Belal (Zisan) | PhishGuard**
