# Malicious IP Intelligence System

An automated, data-driven cyber threat intelligence pipeline developed in Python to parse network communication log archives, programmatically query global threat intelligence platforms, evaluate security risks via a multi-layered classification logic matrix, and generate real-time incident response telemetry dashboards.

---

## 📋 Table of Contents
1. [Project Overview](#-project-overview)
2. [Key Features](#-key-features)
3. [System Architecture & Workflow](#-system-architecture--workflow)
4. [Prerequisites](#-prerequisites)
5. [Installation & Configuration](#-installation--configuration)
6. [Threat Classification Thresholds](#-threat-classification-thresholds)
7. [Sample Output Telemetry](#-sample-output-telemetry)
8. [Incident Response & Mitigation Strategies](#-incident-response--mitigation-strategies)
9. [Project Highlights & Conclusion](#-project-highlights--conclusion)

---

## 🔍 Project Overview
In modern security operations, network environments produce massive, unstructured logs containing thousands of unique connection requests daily. Manually auditing these entities to determine which source IPs represent a credible threat creates a severe bottleneck for security analysts. 

This project bridges the gap between raw unstructured telemetry data and actionable intelligence. By integrating programmatic API access to top-tier cyber defense repositories (**AbuseIPDB**, **VirusTotal**, and **DB-IP**), the system automatically enriches raw network artifacts with global threat feeds, vendor engine indicators, and geographic data, enabling rapid perimeter protection.

---

## 🚀 Key Features
* **Memory-Efficient Data Extraction:** Ingests vast files line-by-line, utilizing regular expressions to instantly parse IPv4 addresses without consuming excessive RAM footprints.
* **Algorithmic Deduplication:** Uses distinct data structures to automatically eliminate redundant log strings, reducing target processing noise.
* **Multi-Platform Enrichment:** Dispatches parallel HTTP queries authenticated via secure API request headers to fetch global, crowdsourced, and multi-vendor engine indicators.
* **Proactive Threat Injection Queue:** Optimizes execution pipelines with slice-sampling while integrating verification addresses (`185.220.101.5` and `45.143.203.2`) to test engine accuracy.
* **Resilient Architecture:** Wraps individual API connections in robust exception handlers, ensuring network timeout barriers or payload exceptions do not crash execution threads.
* **Visual Telemetry Dashboard:** Generates clear text summaries directly within the console window for rapid verification.

---

## 🛠️ System Architecture & Workflow

```text
  [ Raw Log Archives ] (logfiles.log)
          │
          ▼
   ┌──────────────┐
   │ Ingestion &  │ ──► Regex Pattern Tracking (`\d{1,3}\.\d{1,3}...`)
   │ Extraction   │ ──► Mathematical Deduplication Layer via Set Arrays
   └──────────────┘
          │
          ▼
   ┌──────────────┐
   │ Query Loop   │ ──► Multi-threaded Outbound HTTP requests
   │ Enriched API │ ──► Header Authentication (AbuseIPDB, VirusTotal, DB-IP)
   └──────────────┘
          │
          ▼
   ┌──────────────┐
   │ Parsing &    │ ──► Dynamic Threshold Classification Engine
   │ Triaging     │ ──► Risk-Scoring Evaluator (Safe / Suspicious / Malicious)
   └──────────────┘
          │
          ▼
  [ Console Dashboard Metrics ] (Actionable Mitigation Telemetry)
