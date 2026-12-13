# Connect PatchZero to PatchZeroHub

PatchZeroHub sends an approved Python, JavaScript, or TypeScript code excerpt and a finding from its built-in checks. This API asks a code model to suggest a replacement, then returns the replacement and a short explanation. PatchZeroHub keeps it as a draft for a teammate to test and review. Findings outside the supported set go to manual review.

## Start the service

Use Python 3.11 or newer. From the PatchZero checkout, install the standalone API dependencies into your virtual environment.

```powershell
python -m pip install -r requirements-hub-api.txt
```

Run a local OpenAI-compatible model server such as Unsloth Studio or `llama-server`. Add these settings to PatchZero’s `.env`. Use a new randomly generated secret of at least 32 characters.

```dotenv
PATCHZERO_HUB_API_KEY=your-shared-secret
PATCHZERO_HUB_MODEL_BASE_URL=http://127.0.0.1:8001/v1
PATCHZERO_HUB_MODEL_ID=patchzero-coder
PATCHZERO_HUB_MODEL_API_KEY=
```

Set the model ID to the exact alias your server exposes. The model endpoint needs to support JSON schema responses. Set the model API key only if that server requires one. Use a private, approved model endpoint because the model receives code excerpts.

```powershell
python -m uvicorn app.hub_api:app --host 127.0.0.1 --port 8765
```

Interactive docs are at `http://127.0.0.1:8765/docs`. The suggestion endpoint is `POST /api/v1/hub/suggest` and requires `Authorization: Bearer <shared-secret>`. `GET /api/v1/health` reports whether the connection settings are present. A successful suggestion confirms live model inference.

## Configure PatchZeroHub

In PatchZeroHub’s `backend/.env`, set the URL and the same shared secret, then restart NestJS.

```dotenv
PYTHON_AI_URL=http://127.0.0.1:8765/api/v1/hub/suggest
PYTHON_AI_API_KEY=your-shared-secret
PYTHON_AI_TIMEOUT_MS=50000
```

The Hub gives its direct Unsloth adapter priority when `UNSLOTH_BASE_URL` is set. Leave that variable empty to use the PatchZero API path. In **Fix Review**, request a suggestion for a supported finding. Inspect the returned draft and have a teammate test and approve it in the Hub.

For a hosted Hub, run the PatchZero API and model on a private network reachable from the NestJS service, or use an HTTPS service with the shared key. A hosted backend cannot reach the workstation through `127.0.0.1`. Use the `app.hub_api` entry point for the Hub connection. It processes text excerpts only and returns draft text.

## Verification

```powershell
python -m unittest discover -s app/tests -p test_hub_api_contract.py
```

For a live check, start with the pagination finding. Use test values below 1, above 100, and invalid input. Check the resulting draft against all three before recording passing evidence.
