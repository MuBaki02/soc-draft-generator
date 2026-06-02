# SOC Draft Tool

AI-powered Security Operations Center (SOC) automation tool that converts raw security alert JSON into structured escalation emails using Google Gemini.

Built using Streamlit and Google Gemini API to automate SOC alert-to-email conversion and reduce manual incident reporting workload.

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

## Key Highlights

- XDR alert parsing (structured JSON ingestion)
- Prompt engineering for SOC automation
- Gemini API integration
- Streamlit UI for analyst workflow
- Incident escalation email generation

## Supported Alert Formats

This tool processes structured SOC alert JSON from multiple security sources including:

- XDR platforms (e.g. Cortex XDR)
- Office 365 audit logs
- SIEM-enriched alert pipelines
- Vendor-agnostic security event JSON

The parser uses fallback mapping to handle variations in field naming across different systems.

## Installation

Clone the repository:

```bash
git clone https://github.com/MuBaki02/soc-draft-generator.git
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

### Main Page
![Main Page](screenshots/home.png)

SOC Draft Tool interface where analysts input raw alert JSON and API key.

---

### Generated Output
![Generated Output](screenshots/output.png)

AI-generated SOC escalation email based on parsed XDR alert data.
