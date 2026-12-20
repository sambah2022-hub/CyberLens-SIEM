# CyberLens SIEM

**A multi-source security information and event management platform
for security monitoring, threat detection and incident investigation.**

![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-000000?logo=flask&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?logo=sqlite&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?logo=javascript&logoColor=black)
![Cybersecurity](https://img.shields.io/badge/Cybersecurity-SIEM-blue)
![Version](https://img.shields.io/badge/Version-1.0.0-brightgreen)

## Project Overview

CyberLens SIEM is a Python-based security monitoring platform
designed to collect, normalize, analyze and investigate security logs
from multiple sources.

The platform combines automated threat detection, event correlation,
risk scoring, live monitoring and interactive security dashboards
to demonstrate practical Security Operations Center (SOC) workflows.

CyberLens was developed as a cybersecurity portfolio project
with a focus on defensive security, security analytics and
software engineering.

## Dashboard

![CyberLens Security Dashboard](docs/screenshots/Dashboard.png)

## Key Features

### Security Monitoring

- Interactive security dashboard.
- Live log monitoring.
- Automatic dashboard refresh.
- Security event visualization.
- Security alert notifications and investigation.

### Multi-Source Log Analysis

- Linux authentication logs.
- Windows Security event CSV and JSON exports.
- Apache and Nginx access logs.
- Generic structured CSV and JSON logs.
- Automatic log format detection.
- Event normalization.

### Threat Detection

- Brute-force login detection.
- Blacklisted IP detection.
- Suspicious command indicators.
- Credential dumping indicators.
- Suspicious PowerShell indicators.
- Account creation monitoring.
- SQL injection indicators.
- Cross-site scripting indicators.
- Directory traversal indicators.
- Repeated HTTP access denial detection.
- Possible web reconnaissance detection.

### Security Analytics

- Risk scoring from 0 to 100.
- Severity classification.
- Time-window event correlation.
- Configurable system detection rules.
- Event search and filtering.
- Duplicate file and alert prevention.
- Detailed event investigation.

### Reporting

- Security analysis history.
- CSV export.
- Security event and alert summaries.
- Report generation and download.

## Log Explorer

![CyberLens Log Explorer](docs/screenshots/Log-explorer.png)

## Security Alerts

![CyberLens Security Alerts](docs/screenshots/Security-alerts.png)

## Live Security Monitoring

![CyberLens Live Monitoring](docs/screenshots/Live-monitoring.png)

## Security Reports

![CyberLens Security Reports](docs/screenshots/Reports.png)

## System Architecture

```mermaid
flowchart TD

    A[Linux Authentication Logs]
    B[Windows Security Exports]
    C[Apache and Nginx Logs]
    D[Structured CSV and JSON]
    E[Live Log Monitoring]

    A --> F[Manual Log Ingestion]
    B --> F
    C --> F
    D --> F

    F --> G[Format Detection]
    G --> H[Log Parser and Normalization]
    E --> H

    H --> I[Threat Detection Engine]

    I --> J[Risk Scoring]
    I --> K[Event Correlation]
    I --> L[Web Threat Detection]

    J --> M[(SQLite Database)]
    K --> M
    L --> M

    M --> N[Flask Application]

    N --> O[Security Dashboard]
    N --> P[Log Explorer]
    N --> Q[Security Alerts]
    N --> R[Reports and CSV Export]
```

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, Flask |
| Frontend | HTML5, CSS3, JavaScript |
| UI Framework | Bootstrap 5 |
| Database | SQLite |
| ORM | SQLAlchemy |
| Data Visualization | Chart.js |
| Threat Detection | Rule-based detection |
| Event Correlation | Time-window analysis |
| File Fingerprinting | SHA-256 |
| Testing | Python unittest |
| Development Environment | Visual Studio Code |

## Project Structure

```text
CyberLens-SIEM/
│
├── analyzer/
│   ├── parser.py
│   ├── detector.py
│   ├── risk_score.py
│   ├── correlation.py
│   ├── fingerprint.py
│   ├── format_detector.py
│   ├── structured_parser.py
│   └── web_detector.py
│
├── database/
├── routes/
├── templates/
├── static/
├── config/
├── tests/
│   └── test_cyberlens.py
│
├── samples/
├── docs/
│   └── screenshots/
│
├── app.py
├── config.py
├── requirements.txt
├── .gitignore
└── README.md
```

Runtime directories for databases, uploads, logs and generated
reports are intentionally excluded from version control.

## Supported Log Formats

| Source | Formats |
|---|---|
| Linux Authentication | LOG, TXT |
| Windows Security | CSV, JSON |
| Apache Access Logs | LOG, TXT |
| Nginx Access Logs | LOG, TXT |
| Generic Structured Logs | CSV, JSON |

Manual imports support files up to 10 MB and 20,000 events.

Native Windows EVTX ingestion is not currently supported.

## Installation

### Prerequisites

- Python 3
- Git
- A web browser

### Windows Setup

Open PowerShell in the project directory.

Create a virtual environment:

```powershell
python -m venv venv
```

Activate the environment:

```powershell
.\venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
python -m pip install -r requirements.txt
```

Set a temporary local development secret:

```powershell
$env:CYBERLENS_SECRET_KEY = python -c "import secrets; print(secrets.token_hex(32))"
```

Run the application:

```powershell
python app.py
```

Open the browser at:

http://127.0.0.1:5000

## Demonstration

1. Start CyberLens SIEM.
2. Navigate to Log Explorer.
3. Select a synthetic security log from the samples directory.
4. Click Upload & Analyze.
5. Review detected events and their risk levels.
6. Navigate to Security Alerts to investigate findings.
7. Export the results or generate a report.

The included demonstration logs are synthetic and intended for
authorized defensive security testing.

## Automated Testing

Run the test suite:

```powershell
python -m unittest discover -s tests -p "test_cyberlens.py" -v
```

The automated suite contains 21 tests covering:

- Linux and web log parsing.
- Windows CSV ingestion.
- JSON event normalization.
- Invalid file handling.
- File size validation.
- Risk classification.
- Web threat indicators.
- Brute-force detection.
- Blacklisted IP detection.
- File fingerprinting.
- Upload validation and duplicate handling.

The tests isolate selected application components and use
temporary files and mocked processing.

## Security Considerations and Limitations

CyberLens is designed as a local educational and cybersecurity
portfolio project.

- Detection rules identify suspicious indicators rather than
  automatically confirming successful attacks.
- Rule-based analysis may produce false positives or miss
  previously unknown attack patterns.
- The application uses SQLite for local event storage.
- Live monitoring and manual ingestion have different
  processing capabilities.
- Native EVTX ingestion is not implemented.
- Public deployment would require additional authentication,
  authorization, CSRF protection and production hardening.
- Logs may contain sensitive information and should not be
  published without sanitization.

## Skills Demonstrated

- Security Operations Center workflows
- Security log analysis
- SIEM architecture
- Defensive threat detection
- Security event correlation
- Incident investigation
- Python software development
- REST API development
- Database management
- Data visualization
- Automated software testing
- Secure software development practices

## Author

**Samba Bah**

B.Tech Computer Science and Engineering

Punjabi University, Patiala

Interests: Cybersecurity, Security Operations, Digital Forensics
and Security Analytics.

## Project Status

Version 1.0.0 — Local portfolio release.