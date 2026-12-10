# 🛡️ PhishGuard — URL Security Analyzer

\<p align="center">
&#x20; \<b>A Smart URL Security Analysis Tool for Detecting Phishing and Malicious Websites\</b>
\</p>

\<p align="center">
&#x20; Analyze suspicious URLs using custom security checks and VirusTotal threat intelligence.
\</p>

\<p align="center">
&#x20; \<a href="[https://phishguard-qvik.onrender.com](https://phishguard-qvik.onrender.com)">
&#x20;   \<img src="[https://img.shields.io/badge/Live%20Demo-PhishGuard-brightgreen?style=for-the-badge&logo=render](https://img.shields.io/badge/Live%20Demo-PhishGuard-brightgreen?style=for-the-badge\&logo=render)" alt="Live Demo">
&#x20; \</a>
&#x20; \<img src="[https://img.shields.io/badge/Python-3.14%2B-blue?style=for-the-badge&logo=python](https://img.shields.io/badge/Python-3.14%2B-blue?style=for-the-badge\&logo=python)" alt="Python">
&#x20; \<img src="[https://img.shields.io/badge/Flask-3.1-black?style=for-the-badge&logo=flask](https://img.shields.io/badge/Flask-3.1-black?style=for-the-badge\&logo=flask)" alt="Flask">
&#x20; \<img src="[https://img.shields.io/badge/Tests-218%20Passed-success?style=for-the-badge](https://img.shields.io/badge/Tests-218%20Passed-success?style=for-the-badge)" alt="Tests Passed">
\</p>

---

## 🌐 Live Demo

\<p align="center">   \<a href="[https://phishguard-qvik.onrender.com](https://phishguard-qvik.onrender.com)">     \<img src="[https://img.shields.io/badge/OPEN%20PHISHGUARD-Live%20Application-00C853?style=for-the-badge&logo=render](https://img.shields.io/badge/OPEN%20PHISHGUARD-Live%20Application-00C853?style=for-the-badge\&logo=render)" alt="Open PhishGuard">   \</a> \</p>

**Live URL:** [https://phishguard-qvik.onrender.com](https://phishguard-qvik.onrender.com)

> Note: The application is hosted on Render's free instance. It may take some time to wake up after a period of inactivity.

---

## 📖 About the Project

**PhishGuard** is a web-based URL security analysis tool designed to identify potentially malicious and suspicious URLs using a combination of custom security analysis and VirusTotal threat intelligence.

It analyzes multiple URL and domain-level security signals to help users understand potential phishing and malicious website risks through a simple, user-friendly dashboard.

---

## ✨ Key Features

| Feature                       | Description                                                                                 |
| :---------------------------- | :------------------------------------------------------------------------------------------ |
| 🔍 **Custom URL Analysis**    | Evaluates URL characteristics and suspicious patterns using a custom analysis engine.       |
| 🦠 **VirusTotal Integration** | Retrieves URL threat intelligence through the VirusTotal API when an API key is configured. |
| 🌐 **DNS Analysis**           | Performs DNS lookups to gather domain-related information.                                  |
| 🔒 **SSL/TLS Analysis**       | Checks SSL certificate signals to identify potential security concerns.                     |
| ⚠️ **Risk Assessment**        | Combines multiple security signals to generate an overall URL risk assessment.              |
| 📋 **Scan History**           | Maintains scan history using hostname, score, and timestamp without storing complete URLs.  |
| 📄 **PDF Reports**            | Generates downloadable PDF reports containing scan results.                                 |
| ⚡ **Parallel Analysis**       | Runs independent analysis tasks concurrently to improve responsiveness.                     |
| 🚀 **Caching**                | Uses caching to reduce repeated analysis operations.                                        |
| 🛡️ **Security Headers**      | Implements browser security headers to improve application security.                        |

---

## 🛠️ Technology Stack

\<p align="center">
&#x20; \<img src="[https://skillicons.dev/icons?i=python,flask,html,css,js,git,github,linux](https://skillicons.dev/icons?i=python,flask,html,css,js,git,github,linux)" alt="Technology Stack">
\</p>

| Category             | Technologies          |
| :------------------- | :-------------------- |
| Programming Language | Python                |
| Backend Framework    | Flask                 |
| Frontend             | HTML, CSS, JavaScript |
| Threat Intelligence  | VirusTotal API        |
| DNS Analysis         | dnspython             |
| SSL/TLS Analysis     | Python SSL            |
| HTTP Requests        | Requests              |
| PDF Generation       | ReportLab             |
| Domain Extraction    | tldextract            |
| Automated Testing    | pytest                |
| Production Server    | Gunicorn              |
| Deployment           | Render                |
| Version Control      | Git & GitHub          |

---

## 📸 Application Preview

\<!-- Upload screenshots to the screenshots directory and uncomment the corresponding image links. -->

### 🏠 Homepage

\<!-- ![PhishGuard Homepage]\(screenshots/homepage.png) -->

### 🔍 URL Scan Results

\<!-- ![PhishGuard Scan Results]\(screenshots/scan-results.png) -->

### 📋 Scan History

\<!-- ![PhishGuard Scan History]\(screenshots/history.png) -->

### 📄 PDF Report

\<!-- ![PhishGuard PDF Report]\(screenshots/pdf-report.png) -->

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

## 🧪 Running Tests

PhishGuard includes an automated test suite using pytest.

Run the complete test suite:

```bash
pytest -q
```

### Test Results

\<details>
\<summary>\<b>✅ Latest Local Test Results — 218 Passed\</b>\</summary>

```text
218 passed in 3.92s
```

| Metric             |    Result    |
| :----------------- | :----------: |
| Total Tests Passed |      218     |
| Failed Tests       |       0      |
| Execution Time     | 3.92 seconds |

\</details>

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

PhishGuard is deployed on Render using Gunicorn as its production WSGI server.

- **Hosting Platform:** Render
- **Application Framework:** Flask
- **Production Server:** Gunicorn
- **Production URL:** [https://phishguard-qvik.onrender.com](https://phishguard-qvik.onrender.com)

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

\<p align="center">
&#x20; \<b>Tarif Bin Belal (Zisan)\</b>
&#x20; \<br>
&#x20; Cybersecurity Enthusiast | CTF Player | CSE Student
\</p>

\<p align="center">
&#x20; \<a href="[https://github.com/Tarifzisan](https://github.com/Tarifzisan)">
&#x20;   \<img src="[https://img.shields.io/badge/GitHub-Tarifzisan-181717?style=for-the-badge&logo=github](https://img.shields.io/badge/GitHub-Tarifzisan-181717?style=for-the-badge\&logo=github)" alt="GitHub">
&#x20; \</a>
&#x20; \<a href="[https://www.linkedin.com/in/tarif-bin-belal-zisan-a32646329/](https://www.linkedin.com/in/tarif-bin-belal-zisan-a32646329/)">
&#x20;   \<img src="[https://img.shields.io/badge/LinkedIn-Connect-0A66C2?style=for-the-badge&logo=linkedin](https://img.shields.io/badge/LinkedIn-Connect-0A66C2?style=for-the-badge\&logo=linkedin)" alt="LinkedIn">
&#x20; \</a>
&#x20; \<a href="[https://medium.com/@jisantarif55](https://medium.com/@jisantarif55)">
&#x20;   \<img src="[https://img.shields.io/badge/Medium-Read%20Articles-000000?style=for-the-badge&logo=medium](https://img.shields.io/badge/Medium-Read%20Articles-000000?style=for-the-badge\&logo=medium)" alt="Medium">
&#x20; \</a>
\</p>

\<p align="center">
&#x20; \<b>Built with curiosity and a passion for cybersecurity. 🛡️\</b>
\</p>

---

\<p align="center">
&#x20; ⭐ If you find PhishGuard useful, consider giving this repository a star!
&#x20; \<br>\<br>
&#x20; \<b>© 2026 Tarif Bin Belal (Zisan) | PhishGuard\</b>
\</p>
