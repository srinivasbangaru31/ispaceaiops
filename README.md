# TechOps AI Engineering Assistant

TechOps AI supports local voice transcription with `pywhispercpp`, a Python binding for the open-source `whisper.cpp` engine. The multilingual Whisper `base` model recognizes Telugu and many other languages without sending audio to OpenAI or charging per minute. Its model file is about 148 MB and is stored in `.models/whisper`. For higher accuracy at a slower speed, run `python scripts\download_whisper_model.py --model small` and set `WHISPER_MODEL=small` in `.env`.

## Setup on Windows

From the project root in PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python scripts\download_whisper_model.py --model base
```

The model downloader verifies the official model size and SHA-256 before saving it. You only need to download it once.

Sign in to Azure for this app from the project root. This opens browser-based sign-in, stores the Azure CLI session under `.local/azure-cli`, and leaves your normal `%USERPROFILE%\.azure` profile untouched. Browser sign-in is required in tenants where Conditional Access blocks device-code access to Microsoft Graph:

```powershell
.\scripts\azure-login.ps1
```

Complete the browser sign-in, then restart or refresh the app. Assign Reader at the subscriptions you need; Cost & Billing also requires Cost Management Reader, while Activity Logs and metrics require Monitor/Reader access. Use `.\scripts\azure-login.ps1 -UseDeviceCode` only when browser sign-in is unavailable and tenant policy permits device code.

Start the backend in one terminal:

```powershell
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Restart the backend with Ctrl+C and the same command after changing Python files. Keep the frontend Vite server running for hot reload. The backend command intentionally does not watch `.venv` or `.models` recursively.

Start the frontend in another terminal:

```powershell
Set-Location frontend
npm install
npm run dev -- --host 127.0.0.1 --port 5173
```

Open <http://127.0.0.1:5173>, allow microphone access, choose the spoken language and region, then record and press Stop. The app converts the recording to mono 16 kHz WAV, transcribes it locally with Whisper, and submits the transcript to the selected chat provider. For no API charge on answers, select **Ollama (Local)** and keep Ollama running.

The first transcription loads the model into memory and runs on CPU unless the Whisper binding is built with an available accelerator. Ollama keeps its chat model loaded for 30 minutes, and local answers stream into the conversation as they are generated. Whisper supports many languages, but transcription quality varies by language, microphone and background noise.

## Screenshot troubleshooting

Use **＋ Image** in the chat composer to attach up to four PNG, JPEG, or WebP screenshots (5 MB each, 16 MB total). You can include a question or send the screenshot by itself; the assistant will read visible error text and suggest troubleshooting steps. Screenshots are analyzed locally with Ollama's Qwen2.5-VL 3B vision model by default. Download it once with:

```powershell
ollama pull qwen2.5vl:3b
```

The backend starts warming the local vision model in the background so its first answer is less likely to wait on a cold model load. Screenshot answers stream as they are generated, are limited to a concise summary, and large screenshots are resized in the browser before upload. Set `OLLAMA_PREWARM_VISION=false` in `.env` to turn off prewarming.

To use another Ollama vision model, set `OLLAMA_VISION_MODEL` in `.env` to its installed model name. Image questions use the selected provider; with **Ollama (Local)** they stay on your machine.

## Azure inventory API

The subscriptions endpoint reads the signed-in Azure CLI account. Sign in from the same Windows account that runs the backend with `az login`; the backend disables Azure CLI command log files for its child processes. Resource-group and VM endpoints use the active CLI subscription by default, or accept `?subscription_id=<subscription-id>` to select another subscription. The CLI sign-in token cache under `%USERPROFILE%\.azure` must be writable by the backend process, and the signed-in identity needs read access to the selected subscription.

The Azure Operations page also inventories network interfaces, NSGs, VNets, Azure Firewall, Application Gateways, SQL servers, Storage Accounts, App Services, and Function Apps through ARM resource metadata. The **Cost & Billing** page reads Azure Cost Management `ActualCost` by resource/service and day, displays currency-separated totals, and compares a selected date range with the preceding equal-length period. It requires Cost Management Reader at subscription scope; billing-scope data may need separately scoped billing permissions. Azure can revise actuals as usage, credits, and adjustments settle. The **Storage Configuration** page retrieves account ARM settings and reports observed public access, network, HTTPS/TLS, blob recovery, and encryption-key-source details; it never fetches storage keys or data. The **Logs Analysis** page searches Activity Log events by period or text; it does not query guest OS or application logs. Reports can download a CSV and run VM triage from Azure Monitor CPU samples plus Activity Logs. Security lists unhealthy Defender for Cloud assessments with their supplied severity, affected resource, detail, and remediation; its common weak-area checklist is explicitly guidance, not detected findings. Backup & Restore lists Recovery Services protected items and App Service backup history. Backup list responses intentionally omit SAS URLs and connection strings. These are read-only operations and require Reader plus service-specific access (Cost Management Reader for costs, Monitor/Activity Log reads for log search and triage, Security Reader for Defender assessments, Backup Reader/Recovery Services permissions for backup metadata, and Reader for storage account configuration). VM triage is evidence for investigation, not a confirmed root cause.

## Identity and Access Management

Use **Identity & Access Management (IAM)** in the left navigation. The module includes IAM Overview, Entra ID Users, Groups & Memberships, Azure RBAC Role Assignments, User-to-Resource Access Mapping, Privileged Access / PIM, Service Principals & Managed Identities, App Registrations, Guest & External Users, Sign-in & Audit Logs, Conditional Access & MFA, Access Risk Assessment, and IAM Reports. Tables support search and paging; reports can be downloaded as CSV, HTML, Excel-compatible `.xls`, or printed to PDF from the browser. The chat router also retrieves bounded live identity evidence for IAM questions.

The module uses the project-local Azure CLI sign-in. Azure subscription roles do not grant Microsoft Graph directory access. Graph views can require delegated permissions and tenant consent: for example `User.Read.All` for users, group read permissions for membership, `AuditLog.Read.All` for sign-ins and directory audit, `Policy.Read.All` for Conditional Access, and role-management read permissions for directory roles and PIM. Access mapping is partial: management-group roles, deny assignments, PIM eligibility as effective access, Azure Lighthouse, data-plane roles, and service-specific authorization are not fully evaluated. Empty results do not prove that access or events are absent. No IAM operation changes a user, group, role, policy, or Azure resource.

## Helpdesk scope and access boundaries

The assistant routes Azure, security/SOC, infrastructure, DevOps, database, and general questions to specialist guidance. It can troubleshoot logs, errors, and screenshots supplied in chat, and resource inventory rows link into a contextual troubleshooting prompt. For infrastructure beyond Azure inventory, Defender assessments, Azure backup metadata, and VM triage, the app does not connect to customer Windows/Linux hosts, Active Directory, CI/CD platforms, Kubernetes clusters, databases, or mail systems. It must not be treated as having performed a live check in those systems; provide logs or configure an approved integration before relying on live findings.

Cost forecasts, budget-threshold monitoring, reservation/Savings Plan recommendations, detailed capacity/IOPS analysis, scheduled health reports, email notifications, and production user authentication are not configured in this local build. The cost page reports actual charges and evidence-based review opportunities; it does not calculate savings. Storage analysis is configuration-only and does not claim account capacity or data usage. The app has no write/remediation or restore-execution endpoints. Do not expose the development server publicly; production use needs authentication, secret storage, audit retention, and a reviewed identity/permission model. Restore steps are guidance only; use Azure's restore workflow and validate an isolated target before any production cutover.

Run the standard-library checks with `python -m unittest discover -s tests -v` and build the UI from `frontend` with `npm run build`.
