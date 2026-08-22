import re
from pathlib import Path
from urllib.parse import urlparse

EMAIL_FILE=Path("sample_email.txt")
REPORT_FILE=Path("phishing_report.txt")
URGENCY=["urgent","immediately","final warning","act now","within 24 hours","account suspended"]
CREDENTIAL=["verify your account","confirm your password","sign in to verify","update your credentials"]
RISKY={".exe",".scr",".js",".vbs",".bat",".cmd",".iso"}
URL_RE=re.compile(r"https?://[^\\s<>\"]+",re.I)

def domain(address):
    return address.rsplit("@",1)[1].lower() if "@" in address else ""

def parse(text):
    headers={}; body=[]; in_body=False
    for line in text.splitlines():
        if not in_body and not line.strip():
            in_body=True; continue
        if not in_body and ":" in line:
            k,v=line.split(":",1); headers[k.strip().lower()]=v.strip()
        else: body.append(line)
    return headers,"\\n".join(body)

def analyze(headers,body):
    findings=[]; score=0; low=body.lower()
    hits=[x for x in URGENCY if x in low]
    if hits:
        score+=2; findings.append(("MEDIUM","Urgency language",", ".join(hits)))
    if any(x in low for x in CREDENTIAL):
        score+=3; findings.append(("HIGH","Credential/account request","Message requests account verification."))
    sd=domain(headers.get("from","")); rd=domain(headers.get("reply-to",""))
    if sd and rd and sd!=rd:
        score+=3; findings.append(("HIGH","Sender/Reply-To mismatch",f"{sd} vs {rd}"))
    urls=URL_RE.findall(body)
    for url in urls:
        host=(urlparse(url).hostname or "").lower()
        if host and sd and host!=sd:
            score+=2; findings.append(("MEDIUM","External link domain",f"Link points to {host}."))
    att=headers.get("attachment","")
    if att and Path(att).suffix.lower() in RISKY:
        score+=3; findings.append(("HIGH","Risky attachment type",f"Attachment: {att}"))
    rating="HIGH" if score>=8 else "MEDIUM" if score>=4 else "LOW"
    return score,rating,urls,findings

def main():
    headers,body=parse(EMAIL_FILE.read_text(encoding="utf-8"))
    score,rating,urls,findings=analyze(headers,body)
    lines=["PYTHON PHISHING EMAIL ANALYZER","="*38,"",
           f"Subject: {headers.get('subject','Unknown')}",
           f"From: {headers.get('from','Unknown')}",
           f"Reply-To: {headers.get('reply-to','Not provided')}",
           f"Risk Score: {score}",f"Risk Rating: {rating}","",
           f"URLs Found: {len(urls)}","","Findings","-"*38]
    for sev,name,detail in findings:
        lines += [f"[{sev}] {name}",f"  {detail}"]
    lines += ["","Analyst note: This rule-based score identifies indicators for review; it does not prove an email is malicious."]
    report="\\n".join(lines)
    REPORT_FILE.write_text(report,encoding="utf-8")
    print(report)

if __name__=="__main__":
    main()
