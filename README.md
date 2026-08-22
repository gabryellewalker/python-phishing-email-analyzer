# Python Phishing Email Analyzer

## Project Overview
This independent cybersecurity portfolio project uses Python to evaluate a fictional email for common phishing indicators and generate an analyst-friendly risk assessment.

## Skills Demonstrated
- Python
- Email security and phishing analysis
- Regular expressions
- URL/domain parsing
- Conditional logic and risk scoring
- Security automation
- Analyst reporting

## Detection Checks
The script reviews urgency language, credential/account requests, suspicious link domains, sender/Reply-To mismatches, and risky attachment extensions.

## Project Files
- `phishing_email_analyzer.py` — Main script
- `sample_email.txt` — Fictional email
- `phishing_report.txt` — Example generated report
- `requirements.txt` — Dependency notes

## Run
```bash
python3 phishing_email_analyzer.py
```

## Cybersecurity Relevance
Phishing is a common initial-access technique. Analysts review sender information, message content, links, attachments, and context to determine whether a message needs further investigation or containment.

## Portfolio Note
This is an independent cybersecurity portfolio project for educational and professional demonstration. All addresses, domains, URLs, and content are fictional.

## Future Improvements
- Parse `.eml` files
- Inspect additional email headers
- Add attachment hash analysis
- Export JSON/CSV findings
- Add configurable rules
