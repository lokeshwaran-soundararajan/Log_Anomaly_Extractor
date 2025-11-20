---

# 📘 **Log Anomaly Extractor — Rule-Based Security Log Analysis**

## 🔍 Detecting Suspicious Activity in Linux Authentication Logs

This project analyzes raw Linux authentication logs and automatically flags abnormal or high-risk events using rule-based anomaly detection.

---

## 📂 Dataset

This project uses the **Linux_2k.log** file from the public **Linux Logs (Kaggle)** dataset.

### **Sample Logs**

```
Jun 15 02:04:59 combo sshd(pam_unix)[20882]: authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser=
Jun 15 02:04:59 combo sshd(pam_unix)[20883]: authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser=
Jun 15 02:04:59 combo sshd(pam_unix)[20884]: authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser=
Jun 15 04:06:18 combo su(pam_unix)[21416]: session opened for user cyrus by (uid=0)
Jun 15 12:12:34 combo sshd(pam_unix)[23397]: check pass; user unknown
```

These represent typical Linux authentication events such as SSH login attempts, privilege escalations, and unknown user checks.

---

## 🎯 Project Goal

Automatically detect suspicious log activity, including:

* Brute-force login attempts
* Unauthorized privilege escalation
* Login attempts during unusual hours
* Repeated authentication failures
* Probing using unknown users

---

## 🧠 How It Works

### **1. Parsing Raw Log Lines**

The script extracts:

* Timestamp
* Hour of activity
* IP address
* Authentication result
* sudo/su usage
* Unknown user checks

---

### **2. Rule-Based Anomaly Detection**

| Rule                                 | Description                   | Why It Matters                        |
| ------------------------------------ | ----------------------------- | ------------------------------------- |
| **Out-of-hours activity**            | Activity between 11 PM – 6 AM | Attackers prefer low-visibility hours |
| **Repeated authentication failures** | Multiple failed logins        | Indicates brute-force attempts        |
| **Privilege escalation (sudo/su)**   | Attempts to gain root access  | Critical risk                         |
| **Unknown users / check-pass**       | Probing SSH with random users | Reconnaissance behavior               |
| **First-seen IP (optional)**         | New or unusual IP             | Suspicious network activity           |

---

### **3. Output Files**

Two structured outputs are generated:

* `anomalies.json`
* `anomalies.csv`

Each entry includes:

* type
* hour
* IP (if present)
* example log line
* count (for repeated events)
* line index

---

## 📊 Example Output

```
type: out_of_hours
hour: 2
example: Jun 15 02:04:59 combo sshd(pam_unix)[20886]: authentication failure...
```

### **Interpretation**

* Multiple failures occurred at **2:04 AM**
* Identical timestamps → bot/script behavior
* Missing username → suspicious
* Suggests a **scripted brute-force attempt**

---

## 🛠 How to Run

### **Basic Usage**

```bash
python src/anomaly_extractor.py data/Linux_2k.log
```

### **With Custom Parameters**

```bash
python src/anomaly_extractor.py data/Linux_2k.log \
    --out-dir outputs \
    --brute-force-threshold 3 \
    --oh-start 23 \
    --oh-end 6
```

---

## 📁 Recommended Folder Structure

```
log-anomaly-extractor/
│
├── data/
│   └── sample_logs.txt
│
├── src/
│   └── anomaly_extractor.py
│
├── outputs/
│   ├── anomalies.json
│   └── anomalies.csv
│
├── notebooks/
│   └── Log_Anomaly_Extractor_Project.ipynb
│
├── README.md
└── .gitignore
```

---

## 🚀 Next Steps

* Add brute-force sequence detection
* Integrate ML models (Isolation Forest, Autoencoder)
* Create dashboards using Plotly/Matplotlib
* Convert into a CLI tool or package
* Integrate with SIEM pipelines

---

## ✔ Status

The anomaly extractor successfully detected abnormal SSH authentication patterns in the dataset, confirming brute-force-like behavior and unusual login timings.

---
