# TRUSTLENS AI

**Verify before you trust.** TRUSTLENS AI is a student-first web app for preliminary screening of internship offers, scholarships, certificates, job messages and website links.

> Important: this repository is an MVP screening tool, not a fraud-detection authority. It does not browse submitted websites, verify organizations against official registries, or guarantee safety. A low risk score is not proof that an offer is legitimate.

## Features

- Responsive, mobile-first dark dashboard
- URL pattern checks (HTTPS, raw IP, suspicious domain patterns, URL credentials)
- Text screening for common payment, urgency and credential warning phrases
- Transparent findings with severity labels
- FastAPI backend and static frontend
- No account or personal data collection in this MVP

## Tech stack

- HTML, CSS, JavaScript
- Python + FastAPI
- Uvicorn

## Run locally

Requires Python 3.10+.

```bash
git clone https://github.com/YOUR-USERNAME/trustlens-ai.git
cd trustlens-ai
python -m venv .venv
```

Activate the environment:

**Windows**
```bash
.venv\Scripts\activate
```

**macOS / Linux**
```bash
source .venv/bin/activate
```

Install and run:

```bash
pip install -r requirements.txt
uvicorn app:app --reload
```

Open http://127.0.0.1:8000

API health check: http://127.0.0.1:8000/api/health

## API

`POST /api/scan`

Example request:

```json
{
  "url": "https://example.org/apply",
  "description": "Paste the opportunity details here",
  "scan_type": "opportunity"
}
```

The response includes a score, risk label, findings, positive observations and a disclaimer. The score is a simple heuristic generated from visible rules; it is not a calibrated probability.

## Deploy

### Render (backend + frontend together)

1. Push this repository to GitHub.
2. Create a new **Web Service** on Render and connect the repository.
3. Build command: `pip install -r requirements.txt`
4. Start command: `uvicorn app:app --host 0.0.0.0 --port $PORT`
5. Deploy. Render will serve both the API and frontend.

### Other hosting

This project uses FastAPI to serve the frontend and API from one origin. Static-only hosting such as GitHub Pages or Netlify cannot run the Python API by itself. Deploy the API to a Python host and configure a frontend API base URL before separating the frontend.

## Safety and privacy

- Do not paste OTPs, passwords, government ID numbers, private documents or sensitive personal data.
- The MVP does not persist scan reports in a database.
- Do not automatically block, accuse or publicly label an organization based only on this tool's score.
- Verify opportunities through the organization's independently located official website and contact channels.
- Treat HTTPS as an encryption signal only, not a legitimacy signal.

## Roadmap

- [ ] Official-source verification with citations and timestamps
- [ ] Safe domain reputation integrations
- [ ] Optional AI explanation layer (server-side API key; never expose keys in browser code)
- [ ] User accounts and saved reports with explicit consent
- [ ] Community reports with moderation and abuse prevention
- [ ] Automated tests and calibrated scoring

## Contributing

Issues and pull requests are welcome. Include reproducible steps and avoid submitting private information or unverified accusations about real organizations.

## License

MIT — see [LICENSE](LICENSE).
