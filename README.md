# Anomaly Detection on AWS CloudTrail Logs

Unsupervised anomaly detection on 1.94 million real CloudTrail events, with MITRE ATT&CK Cloud Matrix mapping.

---

## Overview

AWS CloudTrail records every API call made against an AWS account — who did it, from where, using what tool, and whether it succeeded. This makes it the primary audit surface for cloud threat detection. The challenge is scale: a busy account generates millions of events per day, making manual review impossible and rule-based detection brittle.

This project applies **Isolation Forest** and **KMeans clustering** to a publicly available CloudTrail dataset from [flaws.cloud](http://flaws.cloud) — a real AWS environment intentionally attacked across a 3.5-year window — to surface behaviorally-anomalous IAM principals and characterize their tactics using the MITRE ATT&CK Cloud Matrix.

---

## Dataset

| Property | Value |
|---|---|
| Source | [flaws.cloud CloudTrail dataset (Kaggle)](https://www.kaggle.com/datasets/nobukim/aws-cloudtrails-dataset-from-flaws-cloud) |
| Events | 1,939,207 |
| Date range | Feb 2017 – Oct 2020 |
| Unique event types | 242+ |
| Unique IAM principals | ~several thousand |
| License | Apache 2.0 |

The dataset captures real attack activity against a deliberately vulnerable AWS training environment, providing ground-truth exposure to reconnaissance, privilege escalation, and defense evasion patterns without synthetic artifacts.

---

## Methodology

### Feature Engineering (Per-Principal Behavioral Profiles)

Rather than flagging individual events, we build a **behavioral fingerprint** for each IAM principal by aggregating over their full activity history. This approach mirrors how experienced analysts actually hunt: patterns across sessions are far more reliable than single-event rules.

| Feature | Security Rationale |
|---|---|
| `iam_mutation_rate` | IAM write ops / total calls — backdoor account creation |
| `discovery_rate` | List\* / Describe\* / Get\* — reconnaissance |
| `credential_api_rate` | AssumeRole, GetSecretValue — credential harvesting |
| `error_rate` | AccessDenied spikes — permission probing |
| `off_hours_rate` | Calls outside 08:00–20:00 UTC — suspicious schedule |
| `unique_services` | Cross-service traversal count |
| `log_defense_evasion` | DeleteTrail / StopLogging / UpdateTrail |
| `rare_event_rate` | Calls in bottom-5% frequency bucket |
| `hour_std` | Temporal irregularity (std dev of call hours) |
| `unique_ips` | Multi-IP usage — shared/compromised key indicator |

### Model 1 — Isolation Forest

Isolation Forest (Liu et al., 2008) isolates anomalies by randomly partitioning the feature space: anomalous principals require fewer splits to isolate than normal ones. Key parameters:

- `n_estimators=300` — sufficient forest size for stable scores
- `contamination=0.02` — 2% prior, conservative for a known-attacked environment
- Features are StandardScaler-normalized before fitting

### Model 2 — KMeans Clustering

KMeans groups principals into behavioral archetypes, allowing us to characterize *what kind* of anomalous behavior each detection represents. The optimal cluster count is selected by maximizing silhouette score across k=2–10.

### MITRE ATT&CK Mapping

Detections are mapped to ATT&CK Cloud Matrix tactics based on the dominant behavioral signals:

| Signal | Tactic | Tactic ID |
|---|---|---|
| DeleteTrail / StopLogging | Defense Evasion | TA0005 |
| CreateUser / AttachUserPolicy | Privilege Escalation | TA0004 |
| AssumeRole / GetSecretValue | Credential Access | TA0006 |
| ListUsers / DescribeInstances | Discovery | TA0007 |
| CreateUser + Discovery combo | Persistence | TA0003 |

---

## Key Findings

### Detection Summary

Analyzing 1.94M events across 3,963 daily sessions, Isolation Forest flagged **199 anomalous sessions** (5% contamination) across five MITRE ATT&CK tactics:

| MITRE Tactic | Tactic ID | Sessions Flagged | Top Signals |
|---|---|---|---|
| Credential Access | TA0006 | 103 | error-rate >70%, credential APIs, cross-service >100 |
| Discovery | TA0007 | 48 | discovery-rate >15–50%, multi-IP |
| Execution / Other | TA0002 | 25 | extreme cross-service breadth, off-hours |
| Privilege Escalation | TA0004 | 16 | iam-mutations >7%, root account, discovery combo |
| Persistence | TA0003 | 5 | IAM write + discovery combination |
| Defense Evasion | TA0005 | 2 | DeleteTrail / StopLogging calls |

### Notable Patterns

**Discovery-as-first-action:** The most common anomaly pattern is a principal whose API call mix is dominated by enumeration APIs (`ListUsers`, `GetAccountAuthorizationDetails`, `DescribeInstances`). This matches real-world post-compromise reconnaissance behavior — an adversary with a stolen key first maps the environment before taking destructive action.

**IAM write + discovery correlation:** Principals that combine high discovery rates with IAM mutations (`CreateUser`, `AttachUserPolicy`) show the hallmarks of a privilege escalation attempt, specifically creating backdoor IAM users or roles for persistent access (**T1136.003**).

**Defense evasion is unambiguous:** Any principal calling `DeleteTrail` or `StopLogging` should be treated as a critical finding regardless of other context. This is an adversary attempting to blind defenders before a high-impact action.

**Error-rate spikes:** Principals with >30% error rates on IAM and S3 APIs are consistent with stolen credential testing — an adversary iterating through APIs to understand what permissions the key holds.

---

## Repository Structure

```
cloud_anomaly_detection/
├── data/
│   ├── raw/
│   │   └── nineteenFeaturesDf.csv        # Source: flaws.cloud CloudTrail dataset
│   └── processed/
│       ├── detection_report.csv          # Top 20 anomaly detections with MITRE mapping
│       ├── all_anomalies.csv             # All flagged principals
│       ├── principal_profiles.csv        # Full behavioral feature matrix
│       └── *.png                         # Exported visualizations
├── notebooks/
│   └── cloudtrail_anomaly_detection.ipynb
├── requirements.txt
└── README.md
```

---

## Setup & Usage

```bash
# Clone the repo
git clone https://github.com/YOUR_USERNAME/cloud_anomaly_detection.git
cd cloud_anomaly_detection

# Install dependencies
pip install -r requirements.txt

# Download dataset (requires Kaggle account)
export KAGGLE_API_TOKEN=your_token_here
mkdir -p data/raw && cd data/raw
kaggle datasets download -d nobukim/aws-cloudtrails-dataset-from-flaws-cloud
unzip aws-cloudtrails-dataset-from-flaws-cloud.zip
cd ../..

# Run the notebook
jupyter notebook notebooks/cloudtrail_anomaly_detection.ipynb
```

---

## Limitations

- **No ground-truth labels** — precision/recall cannot be computed. Future work: compare against labeled attack events from [Stratus Red Team](https://github.com/DataDog/stratus-red-team) simulations.
- **All-time aggregates** — a production system would use rolling behavioral baselines (e.g., 7-day windows) to detect deviations from each principal's own history.
- **No IP enrichment** — correlating `sourceIPAddress` against threat-intel feeds (AbuseIPDB, Shodan) would improve confidence scoring on credential-access detections.
- **No role-chain analysis** — `AssumeRole` lateral movement across accounts requires graph-based modeling (e.g., detecting role chaining to reach high-privilege accounts).

---

## References

- Liu, F. T., Ting, K. M., & Zhou, Z. H. (2008). [Isolation Forest](https://ieeexplore.ieee.org/document/4781136). ICDM 2008.
- MITRE ATT&CK Cloud Matrix: [attack.mitre.org/matrices/enterprise/cloud](https://attack.mitre.org/matrices/enterprise/cloud/)
- Piper, S. (2020). [Public dataset of CloudTrail logs from flaws.cloud](https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/). Summit Route.
- AWS CloudTrail Event Reference: [docs.aws.amazon.com/awscloudtrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference.html)
