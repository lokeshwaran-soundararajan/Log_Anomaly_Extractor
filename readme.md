# \# 📘 Log Anomaly Extractor — Rule-Based Security Log Analysis

# 

# \### 🔍 Detecting Suspicious Activity in Linux Authentication Logs

# 

# This project analyzes raw Linux authentication logs and automatically flags abnormal or high-risk events using rule-based anomaly detection.

# 

# ---

# 

# \## 📂 Dataset

# 

# This project uses the \*\*Linux\_2k.log\*\* file from the public \*\*Linux Logs (Kaggle)\*\* dataset.

# 

# \### \*\*Sample of the dataset:\*\*

# 

# ```

# Jun 15 02:04:59 combo sshd(pam\_unix)\[20882]: authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser=

# Jun 15 02:04:59 combo sshd(pam\_unix)\[20883]: authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser=

# Jun 15 02:04:59 combo sshd(pam\_unix)\[20884]: authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser=

# Jun 15 04:06:18 combo su(pam\_unix)\[21416]: session opened for user cyrus by (uid=0)

# Jun 15 12:12:34 combo sshd(pam\_unix)\[23397]: check pass; user unknown

# ```

# 

# These logs represent typical Linux authentication events such as SSH login attempts, sudo/su privilege escalations, and unknown user checks.

# 

# ---

# 

# \## 🎯 Project Goal

# 

# To automatically detect suspicious log entries that may indicate:

# 

# \* Brute-force login attempts

# \* Unauthorized privilege escalation

# \* Login attempts during unusual hours

# \* Repeated authentication failures

# \* Probing using unknown users

# 

# ---

# 

# \## 🧠 How It Works

# 

# \### \*\*1. Parsing raw log lines\*\*

# 

# The script extracts:

# 

# \* Timestamp

# \* Hour of activity

# \* IP address (if present)

# \* Authentication success/failure

# \* sudo/su usage

# \* Unknown user check events

# 

# ---

# 

# \### \*\*2. Rule-Based Anomaly Detection\*\*

# 

# | Rule                                      | Description                       | Why It Matters                        |

# | ----------------------------------------- | --------------------------------- | ------------------------------------- |

# | \*\*Out-of-hours activity\*\*                 | Activity at 11 PM – 6 AM          | Attackers prefer low-visibility hours |

# | \*\*Repeated authentication failures\*\*      | Possible brute-force attempts     | Indicates password guessing           |

# | \*\*Privilege escalation events (sudo/su)\*\* | Unauthorized root access attempts | Critical security risk                |

# | \*\*Unknown users / check-pass\*\*            | Probe attempts on SSH             | Used for reconnaissance               |

# | \*\*First-seen IP (optional)\*\*              | New IPs appear                    | Unusual network behavior              |

# 

# ---

# 

# \### \*\*3. Output Generation\*\*

# 

# Two structured outputs are created:

# 

# \* `anomalies.json`

# \* `anomalies.csv`

# 

# These files contain detailed information for each anomaly:

# 

# \* type

# \* hour

# \* IP (if found)

# \* example log line

# \* count (if brute-force detected)

# \* line index

# 

# ---

# 

# \## 📊 Example Output (From Your Run)

# 

# ```

# type: out\_of\_hours

# hour: 2

# example: Jun 15 02:04:59 combo sshd(pam\_unix)\[20886]: authentication failure...

# ```

# 

# \### \*\*Interpretation:\*\*

# 

# \* Multiple authentication failures happened at \*\*2:04 AM\*\*

# \* Exact same timestamp for several events → bot/script behavior

# \* `authentication failure` → incorrect password attempts

# \* `pam\_unix` module handles Linux password authentication

# \* Username missing (ruser=) → suspicious

# \* Strongly suggests a \*\*scripted brute-force attempt\*\*

# 

# This confirms the anomaly extractor is working correctly.

# 

# ---

# 

# \## 🛠 How to Run

# 

# \### \*\*Basic usage\*\*

# 

# ```

# python src/anomaly\_extractor.py data/Linux\_2k.log

# ```

# 

# \### \*\*Custom parameters\*\*

# 

# ```

# python src/anomaly\_extractor.py data/Linux\_2k.log \\

# &nbsp; --out-dir outputs \\

# &nbsp; --brute-force-threshold 3 \\

# &nbsp; --oh-start 23 \\

# &nbsp; --oh-end 6

# ```

# 

# ---

# 

# \## 📁 Recommended Folder Structure

# 

# ```

# log-anomaly-extractor/

# │

# ├── data/

# │   └── sample\_logs.txt

# │

# ├── src/

# │   └── anomaly\_extractor.py

# │

# ├── outputs/

# │   ├── anomalies.json

# │   └── anomalies.csv

# │

# ├── notebooks/

# │   └── Log\_Anomaly\_Extractor\_Project.ipynb

# │

# ├── README.md

# └── .gitignore

# ```

# 

# ---

# 

# \## 🚀 Next Steps

# 

# \* Implement brute-force sequence detection

# \* Add ML models for anomaly detection (Isolation Forest, Autoencoder)

# \* Create dashboards with Plotly/Matplotlib

# \* Turn this into a CLI tool or Python package

# \* Integrate with a SIEM-style pipeline

# 

# ---

# 

# \## ✔ Status

# 

# The anomaly extractor successfully detected abnormal SSH authentication patterns and generated structured outputs. The results confirm brute-force-like behavior and unusual login timings in the dataset.

# 



