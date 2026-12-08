# ⚙️ IGYR Admin Operations Deck (Dedicated Standalone Server)

This folder contains the **dedicated Admin Operations Server** that runs independently from the Public portal and SOC.

---

## 🔑 Admin Login Credentials
Configure via Render Environment Variables (`ADMIN_USERNAME`, `ADMIN_PASSWORD`, `ADMIN_AUTH_TOKEN`, `INST_AUTH_TOKEN`). Never commit live secrets to README files.

---

## 🔗 Architecture & Interconnection
* **Shared Database:** Connected to the same MongoDB `igyr_database` cluster as Public and SOC.
* **Instant Updates:** Approving institutes, uploading results, creating schemes, or sending push broadcasts immediately synchronizes across the Public Portal.
* **SOC Integrated:** Reports health, operational telemetry, and metrics to the SOC Command Center via `/health`.

---

## 🚀 Running Locally
```bash
cd admin
pip install -r requirements.txt
python app.py
```
Default URL: `http://localhost:5007/`

---

## ☁️ Deploying on Render as a Web Service
* **Name:** `igyr-admin-panel`
* **Root Directory:** `admin`
* **Build Command:** `pip install -r requirements.txt`
* **Start Command:** `gunicorn app:app`
* **Health Check Path:** `/health`
* **Environment Variables:**
  * `MONGO_URI` = `<set in Render Dashboard>`
  * `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `ADMIN_AUTH_TOKEN`, `INST_AUTH_TOKEN` = `<set in Render Dashboard>`
  * `PYTHON_VERSION` = `3.9.16`
