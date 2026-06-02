# SOC Draft Tool

AI-powered Security Operations Center (SOC) automation tool that converts raw security alert JSON into structured escalation emails using Google Gemini.

Built with Streamlit and Gemini API to reduce manual effort when drafting incident verification and escalation communications.

## Features

- Converts raw alert JSON into SOC escalation emails
- Supports Cortex XDR and other structured alert formats
- Generates professional incident verification messages
- Uses Google Gemini for natural language generation
- Web-based interface built with Streamlit
- Analyst-friendly workflow requiring minimal manual formatting

## Technology Stack

- Python
- Streamlit
- Google Gemini API
- JSON Processing

## Installation

Clone the repository:

```bash
git clone https://github.com/YOUR_USERNAME/SOC-Draft-Tool.git
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Run the application:

```bash
python -m streamlit run app.py
```

## Usage

1. Launch the application.
2. Enter a valid Gemini API key.
3. Paste alert JSON into the input field.
4. Click **Generate SOC Email**.
5. Copy the generated escalation email for analyst review.

## Project Purpose

SOC analysts often spend time manually drafting customer verification and escalation emails from security alerts.

This project automates the drafting process by transforming structured alert data into consistent, professional communications while reducing repetitive analyst workload.

## Screenshot

### 🖥️ Main Page
![Main Page](screenshots/home.png)

SOC Draft Tool interface where analysts input raw alert JSON and API key.

---

### 📄 Generated Output
![Generated Output](screenshots/output.png)

AI-generated SOC escalation email based on parsed XDR alert data.