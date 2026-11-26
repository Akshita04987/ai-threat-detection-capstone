# AI-Based Threat Detection and Prevention System (Capstone)

Design report for an AI-based Threat Detection and Prevention System (TDPS) for a **mid-sized enterprise** (about 1,000 to 3,000 employees, hybrid on-premises and cloud, small SOC).
Course: *Machine Learning Techniques for Cyber Security*.

**Author:** [Your name] | [Roll number] | [Course / Section]

## Full report

- [Capstone report (PDF)](report/Capstone_AI_Threat_Detection_Prevention_System.pdf)
- [Editable version (DOCX)](report/Capstone_AI_Threat_Detection_Prevention_System.docx)

## Summary

| Capstone requirement | Where it is covered in the report |
|:---------------------|:----------------------------------|
| Identify the attack type and propose a detection strategy | Section 2.1: multi-stage intrusion ending in ransomware or data theft; layered ensemble of rules, supervised, unsupervised and behavioural models |
| Features to engineer and why | Section 4: network, host fan-out, beaconing, DNS, authentication, endpoint (ransomware), email and user-baseline features |
| Adversarial attacks and one mitigation | Section 5: evasion, poisoning, model extraction, alert flooding; mitigation is constraint-aware adversarial training |
| XAI for a non-technical stakeholder | Section 6: SHAP explanation plus a plain-language alert card |
| One ethical or privacy concern | Section 7: employee monitoring and profiling (DPDP Act 2023, GDPR, data minimisation, human oversight) |
| Executive Summary, Threat Model (top 5), System Architecture | Sections 1, 2 and 3 |

## Top-5 threats

1. Phishing and credential compromise
2. Ransomware and malware execution
3. Network intrusion, scanning, lateral movement and C2 beaconing
4. Insider threat and data exfiltration
5. Denial of service and web application attacks

## Architecture

![Architecture](figures/arch.png)

Risk-score-based response tiers:

![Response tiers](figures/tiers.png)

Illustrative alert explanation (SHAP-style values, not from a deployed system):

![Alert explanation](figures/shap.png)

## Evidence from our own NSL-KDD experiments

| Finding | Result |
|:--------|:-------|
| Random Forest, random 80/20 split | 99.90% accuracy |
| Random Forest, official KDDTest+ file (unseen attacks) | 77.74% accuracy, about 63% recall |
| Isolation Forest (unsupervised) | F1 0.72 (precision 0.70, recall 0.74) vs K-Means 0.17 and DBSCAN 0.08 |
| Feature engineering (121 to 26 features), Logistic Regression | Accuracy 83.3% to 96.8%; macro F1 0.375 to 0.705 |

These results motivated the hybrid design. NSL-KDD is an older benchmark, so the numbers show the method rather than production performance. The notebook is in [`notebooks/`](notebooks/nsl_kdd_experiments.ipynb).

## Repository structure

```
.
├── README.md
├── report/        Final report (PDF and DOCX)
├── figures/       Architecture, response-tier and XAI figures
├── notebooks/     Executed NSL-KDD experiments
└── src/           Script that regenerates the figures
```

## Reproduce the figures

```bash
pip install -r requirements.txt
cd src && python generate_figures.py
```
