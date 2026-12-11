import { useEffect, useRef, useState } from "react";
import "./index.css";

type Message = {
  role: "user" | "assistant";
  content: string;
  images?: string[];
  question?: string;
};

type ImageAttachment = { name: string; dataUrl: string; size: number };
type WorkspaceSection = "assistant" | "azure" | "infrastructure" | "networking" | "cost" | "storage" | "logs" | "security" | "backup" | "iam" | "knowledge" | "reports";
type IamView = "IAM Overview" | "Entra ID Users" | "Groups & Memberships" | "Azure RBAC Role Assignments" | "User-to-Resource Access Mapping" | "Privileged Access / PIM" | "Service Principals & Managed Identities" | "App Registrations" | "Guest & External Users" | "Sign-in & Audit Logs" | "Conditional Access & MFA" | "Access Risk Assessment" | "IAM Reports";
type IamRow = Record<string, unknown>;
type GeneratedReport = { title: string; collectedAt: string; rows: Record<string, unknown>[]; metadata: Record<string, string | number | boolean | null>; limitations: string[] };

const REPORT_MODULES = ["Azure Operations", "Infrastructure", "Networking", "Cost & Billing", "Storage Configuration", "Logs Analysis", "Security", "Backup & Restore", "Identity & Access Management", "VM Incident RCA", "App Service Backup History"] as const;

const IAM_VIEWS: IamView[] = ["IAM Overview", "Entra ID Users", "Groups & Memberships", "Azure RBAC Role Assignments", "User-to-Resource Access Mapping", "Privileged Access / PIM", "Service Principals & Managed Identities", "App Registrations", "Guest & External Users", "Sign-in & Audit Logs", "Conditional Access & MFA", "Access Risk Assessment", "IAM Reports"];

type AzureInventory = {
  subscriptions: Array<{ subscription_id: string; name: string; state: string; is_default?: boolean }>;
  active_subscription_id: string;
  resource_groups: Array<{ name: string; location: string | null }>;
  virtual_machines: Array<{
    name: string;
    resource_id?: string;
    location: string | null;
    resource_group: string | null;
    power_state: string;
    vm_size: string | null;
  }>;
  network_interfaces: Array<{ name: string; location: string | null; resource_group: string | null; resource_id: string; type: string }>;
  network_security_groups: Array<{ name: string; location: string | null; resource_group: string | null; resource_id: string; type: string }>;
  virtual_networks?: Array<{ name: string; location: string | null; resource_group: string | null; resource_id: string; type: string }>;
  firewalls?: Array<{ name: string; location: string | null; resource_group: string | null; resource_id: string; type: string }>;
  application_gateways?: Array<{ name: string; location: string | null; resource_group: string | null; resource_id: string; type: string }>;
  sql_servers?: Array<{ name: string; location: string | null; resource_group: string | null; resource_id: string; type: string }>;
  storage_accounts?: Array<{ name: string; location: string | null; resource_group: string | null; resource_id: string; type: string }>;
  app_services?: Array<{ name: string; location: string | null; resource_group: string | null; resource_id: string; type: string; service_type?: string }>;
  function_apps?: Array<{ name: string; location: string | null; resource_group: string | null; resource_id: string; type: string; service_type?: string }>;
};

type SecurityIntel = Record<string, any>;
const SECURITY_VIEWS = ["Security Overview", "Security Posture", "Secure Score", "Security Recommendations", "Security Alerts", "Security Incidents", "Attack Path Analysis", "Vulnerability Assessment", "Security Inventory", "Cloud Security Explorer", "Regulatory Compliance", "Workload Protections", "Data and AI Security", "Sensitive Data Discovery", "Data Threat Detection", "Network Security", "DevOps Security", "Defender Coverage", "Environment Settings", "Security Risk Assessment", "Remediation Management", "Security Reports", "Security Investigation History"] as const;
type BackupInventory = { vault_count: number; protected_items: Array<{ vault: string; resource_group: string; name: string; workload_type?: string; health?: string; protection_state?: string; last_backup_status?: string; last_backup_time?: string; last_recovery_point?: string; policy_id?: string }>; partial?: boolean; failed_vaults?: string[] };
type AppBackupHistory = { name: string; status: string; created?: string; finished?: string; last_restore?: string; size_bytes?: number; scheduled?: boolean }[];
type CostReport = { data_source: string; subscription_id: string; collected_at_utc: string; period: { from: string; to: string }; comparison_period?: { from: string; to: string } | null; totals_by_currency: Record<string, number>; comparison_totals_by_currency: Record<string, number>; daily_by_currency: Array<{ date: string; totals_by_currency: Record<string, number> }>; top_resources: Array<{ resource_id?: string; service?: string; cost?: number; currency?: string; usage_date?: string }>; row_count: number; partial: boolean; billing_latency_note: string; currency_handling: string; estimate: boolean };
type StorageAccountAssessment = { name: string; resource_id: string; resource_group?: string; location?: string; sku?: string; access_tier?: string; public_network_access?: string; public_blob_access_allowed?: boolean | null; secure_transfer_required?: boolean | null; minimum_tls_version?: string | null; network_default_action?: string; network_rule_count: number; private_endpoint_count: number; blob_soft_delete_enabled?: boolean | null; blob_versioning_enabled?: boolean | null; encryption_key_source?: string; findings: Array<{ title: string; severity: string; recommendation: string }> };
type StorageAssessment = { data_source: string; subscription_id: string; account_count: number; accounts: StorageAccountAssessment[]; failed_count: number; omitted_count: number; failures: Array<{ resource_id: string; error: string }>; limitations: string[] };
type ActivityLogReport = { data_source: string; subscription_id: string; period_hours: number; collected_at_utc: string; total_events: number; search?: string; events: Array<{ timestamp?: string; operation?: string; status?: string; resource_group?: string; resource_id?: string; level?: string; correlation_id?: string; description?: string }> };

const WORKSPACE_SECTIONS: Array<{ id: WorkspaceSection; label: string; icon: string; description: string }> = [
  { id: "assistant", label: "AI Assistant", icon: "âœ¦", description: "Ask questions and troubleshoot technical issues." },
  { id: "azure", label: "Azure Operations", icon: "â˜", description: "Review subscriptions, resource groups, and Azure inventory." },
  { id: "infrastructure", label: "Infrastructure", icon: "âŒ˜", description: "Review virtual machines and their runtime states." },
  { id: "networking", label: "Networking", icon: "âŒ", description: "Review network interfaces and security groups." },
  { id: "cost", label: "Cost & Billing", icon: "$", description: "Review actual Azure spend, daily charges, top resources, and cost review opportunities." },
  { id: "storage", label: "Storage Configuration", icon: "â–§", description: "Review storage account security, network, encryption, and recovery settings." },
  { id: "logs", label: "Logs Analysis", icon: "â‰‹", description: "Search recent Azure Activity Logs by time range or text." },
  { id: "security", label: "Security", icon: "â›¨", description: "Review Defender for Cloud findings, severity, and remediation guidance." },
  { id: "backup", label: "Backup & Restore", icon: "â—«", description: "Review protected workloads, last backup state, and recovery points." },
  { id: "iam", label: "Identity & Access Management (IAM)", icon: "â™™", description: "Review live Entra identities, Azure RBAC, privileged access, and sign-in evidence." },
  { id: "knowledge", label: "Knowledge Base", icon: "â–¤", description: "Search indexed guidance and ask TechOps AI for help." },
  { id: "reports", label: "Reports", icon: "â—·", description: "Generate evidence-backed reports across connected Azure modules." },
];

const COMMON_SECURITY_CHECKS = [
  { title: "Public management ports", severity: "Critical", details: "RDP (3389), SSH (22), or management endpoints exposed to the internet increase brute-force and exploitation risk.", recommendation: "Restrict source IP ranges, use just-in-time access or a private access path, and review NSG and firewall rules." },
  { title: "Overly permissive network rules", severity: "High", details: "Inbound allow rules from Any or broad internet ranges can expose workloads and management services.", recommendation: "Replace broad sources with approved CIDRs, limit destination ports, and remove unused rules after owner review." },
  { title: "Public storage access", severity: "High", details: "Anonymous blob access or public network exposure can disclose sensitive data.", recommendation: "Disable anonymous access, use private endpoints where suitable, restrict network access, and review data access logs." },
  { title: "Weak TLS or HTTP-only endpoints", severity: "High", details: "Outdated TLS settings or unencrypted HTTP can weaken confidentiality and integrity in transit.", recommendation: "Enforce HTTPS and current TLS policy, disable older protocols where supported, and validate clients before rollout." },
  { title: "Excessive identity permissions", severity: "High", details: "Broad Owner/Contributor roles and long-lived credentials increase the impact of account compromise.", recommendation: "Apply least privilege, remove stale role assignments, prefer managed identities, and use time-bound elevation." },
  { title: "Missing backup protection", severity: "Medium", details: "Critical services without recent protected recovery points may not meet recovery objectives.", recommendation: "Assign an approved backup policy, monitor job failures, and regularly test restore to an isolated target." },
];

const LANGUAGE_LOCALES = [
  "en-US", "en-GB", "en-IN", "en-AU", "es-ES", "es-MX", "pt-BR", "pt-PT",
  "fr-FR", "fr-CA", "de-DE", "it-IT", "nl-NL", "ru-RU", "uk-UA", "pl-PL",
  "cs-CZ", "sk-SK", "hu-HU", "ro-RO", "bg-BG", "el-GR", "tr-TR", "ar-SA",
  "ar-EG", "he-IL", "fa-IR", "hi-IN", "bn-IN", "te-IN", "ta-IN", "mr-IN",
  "ur-PK", "gu-IN", "kn-IN", "ml-IN", "pa-IN", "or-IN", "ne-NP", "si-LK",
  "zh-CN", "zh-TW", "yue-HK", "ja-JP", "ko-KR", "id-ID", "ms-MY", "th-TH",
  "vi-VN", "fil-PH", "sw-KE", "am-ET", "af-ZA", "zu-ZA", "da-DK", "sv-SE",
  "nb-NO", "fi-FI", "is-IS", "et-EE", "lv-LV", "lt-LT", "hr-HR", "sr-RS",
  "sl-SI", "bs-BA", "mk-MK", "sq-AL", "hy-AM", "ka-GE", "az-AZ", "kk-KZ",
  "uz-UZ", "mn-MN", "my-MM", "km-KH", "lo-LA", "ps-AF", "ha-NG", "yo-NG",
  "ig-NG", "rw-RW", "so-SO", "ga-IE", "cy-GB", "eu-ES", "gl-ES", "ca-ES",
] as const;

const languageNames = new Intl.DisplayNames(["en"], { type: "language" });

const ASSISTANT_UI = {
  en: { workspace: "WORKSPACE", welcome: "Your AI operations workspace", tagline: "Type or speak. Ask questions and troubleshoot technical issues.", conversation: "CONVERSATION", newChat: "＋ New chat", provider: "AI Provider", language: "Language and region", voice: "Voice response", placeholder: "Type your question or press the microphone to speak...", image: "＋ Image", mic: "Mic", send: "Send", readAloud: "▶ Read aloud", save: "Save response as report", local: "Local workspace", greeting: "Hello! I am TechOps AI. You can type or speak to me. Ask general questions or anything about Azure, IT infrastructure, networking, Windows or Linux." },
  te: { workspace: "పని ప్రదేశం", welcome: "మీ AI ఆపరేషన్స్ కార్యస్థలం", tagline: "టైప్ చేయండి లేదా మాట్లాడండి. ప్రశ్నలు అడగండి, సాంకేతిక సమస్యలను పరిష్కరించండి.", conversation: "సంభాషణ", newChat: "＋ కొత్త చాట్", provider: "AI ప్రొవైడర్", language: "భాష మరియు ప్రాంతం", voice: "వాయిస్ సమాధానం", placeholder: "మీ ప్రశ్నను టైప్ చేయండి లేదా మాట్లాడటానికి మైక్రోఫోన్ నొక్కండి...", image: "＋ చిత్రం", mic: "మైక్", send: "పంపండి", readAloud: "▶ చదివి వినిపించు", save: "సమాధానాన్ని నివేదికగా సేవ్ చేయండి", local: "స్థానిక కార్యస్థలం", greeting: "హలో! నేను TechOps AI. మీరు టైప్ చేయవచ్చు లేదా మాట్లాడవచ్చు. Azure, IT మౌలిక సదుపాయాలు, నెట్‌వర్కింగ్, Windows లేదా Linux గురించి ప్రశ్నలు అడగండి." },
  hi: { workspace: "कार्यस्थल", welcome: "आपका AI संचालन कार्यक्षेत्र", tagline: "लिखें या बोलें। प्रश्न पूछें और तकनीकी समस्याओं का समाधान करें।", conversation: "बातचीत", newChat: "＋ नई चैट", provider: "AI प्रदाता", language: "भाषा और क्षेत्र", voice: "आवाज़ में जवाब", placeholder: "अपना प्रश्न लिखें या बोलने के लिए माइक्रोफ़ोन दबाएँ...", image: "＋ छवि", mic: "माइक", send: "भेजें", readAloud: "▶ ज़ोर से पढ़ें", save: "जवाब को रिपोर्ट के रूप में सहेजें", local: "स्थानीय कार्यक्षेत्र", greeting: "नमस्ते! मैं TechOps AI हूँ। आप लिख सकते हैं या बोल सकते हैं। Azure, IT इन्फ्रास्ट्रक्चर, नेटवर्किंग, Windows या Linux के बारे में पूछें।" },
  es: { workspace: "ESPACIO DE TRABAJO", welcome: "Tu espacio de operaciones de IA", tagline: "Escribe o habla. Haz preguntas y resuelve problemas técnicos.", conversation: "CONVERSACIÓN", newChat: "＋ Nuevo chat", provider: "Proveedor de IA", language: "Idioma y región", voice: "Respuesta por voz", placeholder: "Escribe tu pregunta o pulsa el micrófono para hablar...", image: "＋ Imagen", mic: "Micrófono", send: "Enviar", readAloud: "▶ Leer en voz alta", save: "Guardar respuesta como informe", local: "Espacio local", greeting: "¡Hola! Soy TechOps AI. Puedes escribir o hablar conmigo. Pregunta sobre Azure, infraestructura de TI, redes, Windows o Linux." },
} as const;

function getAssistantUi(locale: string) {
  const language = locale.split("-")[0].toLowerCase();
  return ASSISTANT_UI[language as keyof typeof ASSISTANT_UI] ?? ASSISTANT_UI.en;
}

const SECTION_LABELS: Record<string, Partial<Record<WorkspaceSection, string>>> = {
  te: { assistant: "AI సహాయకుడు", azure: "Azure ఆపరేషన్స్", infrastructure: "మౌలిక సదుపాయాలు", networking: "నెట్‌వర్కింగ్", cost: "ఖర్చులు & బిల్లింగ్", storage: "స్టోరేజ్ కాన్ఫిగరేషన్", logs: "లాగ్‌ల విశ్లేషణ", security: "భద్రత", backup: "బ్యాకప్ & పునరుద్ధరణ", iam: "గుర్తింపు & ప్రాప్యత నిర్వహణ (IAM)", knowledge: "జ్ఞాన కేంద్రం", reports: "నివేదికలు" },
  hi: { assistant: "AI सहायक", azure: "Azure संचालन", infrastructure: "बुनियादी ढाँचा", networking: "नेटवर्किंग", cost: "लागत और बिलिंग", storage: "स्टोरेज कॉन्फ़िगरेशन", logs: "लॉग विश्लेषण", security: "सुरक्षा", backup: "बैकअप और पुनर्स्थापना", iam: "पहचान और पहुँच प्रबंधन (IAM)", knowledge: "ज्ञान केंद्र", reports: "रिपोर्ट" },
  es: { assistant: "Asistente de IA", azure: "Operaciones de Azure", infrastructure: "Infraestructura", networking: "Redes", cost: "Costos y facturación", storage: "Configuración de almacenamiento", logs: "Análisis de registros", security: "Seguridad", backup: "Copia de seguridad y restauración", iam: "Gestión de identidades y acceso (IAM)", knowledge: "Base de conocimientos", reports: "Informes" },
};

function getSectionLabel(section: WorkspaceSection, fallback: string, locale: string) {
  return SECTION_LABELS[locale.split("-")[0].toLowerCase()]?.[section] ?? fallback;
}

function renderInlineMarkdown(text: string) {
  const tokens = text.split(/(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)/g);
  return tokens.map((token, index) => {
    if (token.startsWith("**") && token.endsWith("**")) return <strong key={index}>{token.slice(2, -2)}</strong>;
    if (token.startsWith("`") && token.endsWith("`")) return <code key={index}>{token.slice(1, -1)}</code>;
    if (token.startsWith("*") && token.endsWith("*")) return <em key={index}>{token.slice(1, -1)}</em>;
    return token;
  });
}

function renderMarkdown(content: string) {
  const blocks: ReturnType<typeof renderInlineMarkdown> = [];
  const lines = content.replace(/\r\n?/g, "\n").split("\n");
  let codeLines: string[] = [];
  let inCode = false;
  lines.forEach((line, index) => {
    if (line.trimStart().startsWith("```")) {
      if (inCode) blocks.push(<pre className="chat-code-block" key={`code-${index}`}><code>{codeLines.join("\n")}</code></pre>);
      codeLines = [];
      inCode = !inCode;
      return;
    }
    if (inCode) { codeLines.push(line); return; }
    if (!line.trim()) return;
    const heading = line.match(/^\s{0,3}(#{1,3})\s+(.+)$/);
    if (heading) { blocks.push(<h3 className="chat-answer-heading" key={index}>{renderInlineMarkdown(heading[2])}</h3>); return; }
    const bullet = line.match(/^\s*[-*+]\s+(.+)$/);
    const numbered = line.match(/^\s*\d+[.)]\s+(.+)$/);
    if (bullet || numbered) { blocks.push(<p className="chat-answer-list-item" key={index}>{numbered ? `${numbered[0].match(/^\s*\d+[.)]/)?.[0].trim()} ` : "• "}{renderInlineMarkdown((bullet ?? numbered)![1])}</p>); return; }
    blocks.push(<p key={index}>{renderInlineMarkdown(line)}</p>);
  });
  if (inCode && codeLines.length) blocks.push(<pre className="chat-code-block" key="code-final"><code>{codeLines.join("\n")}</code></pre>);
  return blocks;
}

function getLanguageName(locale: string): string | undefined {
  try {
    const canonicalLocale = Intl.getCanonicalLocales(locale)[0];
    return languageNames.of(canonicalLocale) ?? canonicalLocale;
  } catch {
    return undefined;
  }
}

function resourceLabel(resource: { type: string; service_type?: string }): string {
  return resource.service_type || resource.type;
}

function displayCost(amount: number, currency: string): string {
  try { return new Intl.NumberFormat(undefined, { style: "currency", currency, maximumFractionDigits: 2 }).format(amount); }
  catch { return `${amount.toFixed(2)} ${currency}`; }
}

async function convertRecordingToWav(recording: Blob): Promise<Blob> {
  const AudioContextConstructor = window.AudioContext ||
    (window as typeof window & { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
  if (!AudioContextConstructor) throw new Error("This browser cannot prepare audio for local transcription.");

  const context = new AudioContextConstructor();
  try {
    const decoded = await context.decodeAudioData(await recording.arrayBuffer());
    const targetSampleRate = 16000;
    let monoSamples: Float32Array;
    if (typeof OfflineAudioContext !== "undefined") {
      const offline = new OfflineAudioContext(
        1,
        Math.ceil(decoded.duration * targetSampleRate),
        targetSampleRate,
      );
      const source = offline.createBufferSource();
      source.buffer = decoded;
      source.connect(offline.destination);
      source.start();
      monoSamples = (await offline.startRendering()).getChannelData(0);
    } else {
      const channels = Array.from(
        { length: decoded.numberOfChannels },
        (_, i) => decoded.getChannelData(i),
      );
      const step = decoded.sampleRate / targetSampleRate;
      monoSamples = new Float32Array(Math.ceil(decoded.length / step));
      const monoAt = (position: number) => channels.reduce(
        (sum, channel) => sum + (channel[position] ?? 0), 0,
      ) / channels.length;
      for (let i = 0; i < monoSamples.length; i++) {
        const position = i * step;
        const left = Math.floor(position);
        const fraction = position - left;
        monoSamples[i] = monoAt(left) * (1 - fraction) + monoAt(Math.min(left + 1, decoded.length - 1)) * fraction;
      }
    }

    const sampleCount = monoSamples.length;
    const wav = new ArrayBuffer(44 + sampleCount * 2);
    const view = new DataView(wav);
    const writeText = (offset: number, value: string) => {
      for (let i = 0; i < value.length; i++) view.setUint8(offset + i, value.charCodeAt(i));
    };
    writeText(0, "RIFF");
    view.setUint32(4, 36 + sampleCount * 2, true);
    writeText(8, "WAVE");
    writeText(12, "fmt ");
    view.setUint32(16, 16, true);
    view.setUint16(20, 1, true);
    view.setUint16(22, 1, true);
    view.setUint32(24, targetSampleRate, true);
    view.setUint32(28, targetSampleRate * 2, true);
    view.setUint16(32, 2, true);
    view.setUint16(34, 16, true);
    writeText(36, "data");
    view.setUint32(40, sampleCount * 2, true);

    for (let i = 0; i < sampleCount; i++) {
      const sample = monoSamples[i] ?? 0;
      const clamped = Math.max(-1, Math.min(1, sample));
      view.setInt16(44 + i * 2, clamped < 0 ? clamped * 0x8000 : clamped * 0x7fff, true);
    }
    return new Blob([wav], { type: "audio/wav" });
  } finally {
    await context.close();
  }
}

function readAsDataUrl(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => typeof reader.result === "string"
      ? resolve(reader.result)
      : reject(new Error("Could not read screenshot."));
    reader.onerror = () => reject(new Error("Could not read screenshot."));
    reader.readAsDataURL(blob);
  });
}

async function prepareScreenshot(file: File): Promise<ImageAttachment> {
  const bitmap = await createImageBitmap(file);
  try {
    const maxDimension = 1600;
    const scale = Math.min(1, maxDimension / Math.max(bitmap.width, bitmap.height));
    let imageBlob: Blob = file;

    if (scale < 1) {
      const canvas = document.createElement("canvas");
      canvas.width = Math.round(bitmap.width * scale);
      canvas.height = Math.round(bitmap.height * scale);
      const context = canvas.getContext("2d");
      if (!context) throw new Error("Could not prepare this screenshot for analysis.");
      context.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
      imageBlob = await new Promise<Blob>((resolve, reject) => {
        canvas.toBlob(
          blob => blob ? resolve(blob) : reject(new Error("Could not prepare this screenshot for analysis.")),
          file.type,
          0.88,
        );
      });
    }

    return { name: file.name, dataUrl: await readAsDataUrl(imageBlob), size: imageBlob.size };
  } finally {
    bitmap.close();
  }
}

async function consumeChatStream(
  response: Response,
  onToken: (token: string) => void,
  onStage: (stage: string) => void,
): Promise<string> {
  if (!response.body) throw new Error("The backend did not start a streaming response.");

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let answer = "";

  const consumeFrames = (input: string) => {
    buffer += input;
    const frames = buffer.split(/\r?\n\r?\n/);
    buffer = frames.pop() ?? "";
    for (const frame of frames) {
      const dataLine = frame.split(/\r?\n/).find(line => line.startsWith("data:"));
      if (!dataLine) continue;
      const event = JSON.parse(dataLine.slice(5).trim()) as {
        type: string;
        text?: string;
        detail?: string;
      };
      if (event.type === "start") onStage("Starting local AI...");
      if (event.type === "token" && event.text) {
        answer += event.text;
        onToken(answer);
      }
      if (event.type === "error") throw new Error(event.detail || "Local AI response failed.");
    }
  };

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    consumeFrames(decoder.decode(value, { stream: true }));
  }
  consumeFrames(decoder.decode());
  if (!answer.trim()) throw new Error("The local AI returned an empty answer.");
  return answer;
}

function App() {
  const [provider, setProvider] = useState("ollama");
  const [activeSection, setActiveSection] = useState<WorkspaceSection>("assistant");
  const [azureInventory, setAzureInventory] = useState<AzureInventory | null>(null);
  const [selectedSubscriptionId, setSelectedSubscriptionId] = useState("");
  const [inventoryLoading, setInventoryLoading] = useState(false);
  const [inventoryError, setInventoryError] = useState("");
  const [rcaVmId, setRcaVmId] = useState("");
  const [rcaHours, setRcaHours] = useState(6);
  const [rcaResult, setRcaResult] = useState<Record<string, unknown> | null>(null);
  const [rcaLoading, setRcaLoading] = useState(false);
  const [rcaError, setRcaError] = useState("");
  const [securityIntel, setSecurityIntel] = useState<SecurityIntel | null>(null);
  const [securityView, setSecurityView] = useState<(typeof SECURITY_VIEWS)[number]>("Security Overview");
  const [securitySubscriptionScope, setSecuritySubscriptionScope] = useState("selected");
  const [securitySearch, setSecuritySearch] = useState("");
  const [securitySeverity, setSecuritySeverity] = useState("All");
  const [securitySubscriptionFilter, setSecuritySubscriptionFilter] = useState("All");
  const [securityResourceGroupFilter, setSecurityResourceGroupFilter] = useState("All");
  const [securityResourceTypeFilter, setSecurityResourceTypeFilter] = useState("All");
  const [securityStatusFilter, setSecurityStatusFilter] = useState("All");
  const [securitySelectedRecord, setSecuritySelectedRecord] = useState<Record<string, any> | null>(null);
  const [securityHistory, setSecurityHistory] = useState<Array<Record<string, any>>>([]);
  const [securityError, setSecurityError] = useState("");
  const [securityLoading, setSecurityLoading] = useState(false);
  const [backupInventory, setBackupInventory] = useState<BackupInventory | null>(null);
  const [backupError, setBackupError] = useState("");
  const [backupLoading, setBackupLoading] = useState(false);
  const [appBackupResourceId, setAppBackupResourceId] = useState("");
  const [appBackupRows, setAppBackupRows] = useState<AppBackupHistory | null>(null);
  const [appBackupError, setAppBackupError] = useState("");
  const [appBackupLoading, setAppBackupLoading] = useState(false);
  const [costReport, setCostReport] = useState<CostReport | null>(null);
  const [costError, setCostError] = useState("");
  const [costLoading, setCostLoading] = useState(false);
  const [costFrom, setCostFrom] = useState(() => new Date(Date.now() - 30 * 86400000).toISOString().slice(0, 10));
  const [costTo, setCostTo] = useState(() => new Date(Date.now() - 86400000).toISOString().slice(0, 10));
  const [storageAssessment, setStorageAssessment] = useState<StorageAssessment | null>(null);
  const [storageError, setStorageError] = useState("");
  const [storageLoading, setStorageLoading] = useState(false);
  const [activityLogs, setActivityLogs] = useState<ActivityLogReport | null>(null);
  const [activityLogError, setActivityLogError] = useState("");
  const [activityLogLoading, setActivityLogLoading] = useState(false);
  const [activityLogHours, setActivityLogHours] = useState(24);
  const [activityLogSearch, setActivityLogSearch] = useState("");
  const [iamView, setIamView] = useState<IamView>("IAM Overview");
  const [iamData, setIamData] = useState<Record<string, any> | null>(null);
  const [iamUsers, setIamUsers] = useState<IamRow[]>([]);
  const [iamGroups, setIamGroups] = useState<IamRow[]>([]);
  const [iamLoading, setIamLoading] = useState(false);
  const [iamError, setIamError] = useState("");
  const [iamSearch, setIamSearch] = useState("");
  const [iamPage, setIamPage] = useState(1);
  const [iamPageSize, setIamPageSize] = useState(50);
  const [iamUserId, setIamUserId] = useState("");
  const [iamGroupId, setIamGroupId] = useState("");
  const [iamAuditKind, setIamAuditKind] = useState<"sign-ins" | "audit-logs">("sign-ins");
  const [iamAuditDays, setIamAuditDays] = useState(7);
  const [iamReportKind, setIamReportKind] = useState("User Access Inventory");
  const [reportModule, setReportModule] = useState<(typeof REPORT_MODULES)[number]>("Azure Operations");
  const [generatedReport, setGeneratedReport] = useState<GeneratedReport | null>(null);
  const [reportLoading, setReportLoading] = useState(false);
  const [reportError, setReportError] = useState("");
  const [reportSearch, setReportSearch] = useState("");
  const [reportResourceGroup, setReportResourceGroup] = useState("");
  const [reportResourceType, setReportResourceType] = useState("");
  const [reportRegion, setReportRegion] = useState("");
  const [speechLocale, setSpeechLocale] = useState<string>("en-US");
  const [customLocale, setCustomLocale] = useState("");
  const [question, setQuestion] = useState("");
  const [imageAttachments, setImageAttachments] = useState<ImageAttachment[]>([]);
  const [messages, setMessages] = useState<Message[]>([
    {
      role: "assistant",
      content: "Hello! I am TechOps AI. You can type or speak to me. Ask general questions or anything about Azure, IT infrastructure, networking, Windows or Linux."
    }
  ]);

  const [loading, setLoading] = useState(false);
  const [loadingStage, setLoadingStage] = useState("");
  const [apiStatus, setApiStatus] = useState("Checking...");
  const [error, setError] = useState("");
  const [listening, setListening] = useState(false);
  const [speaking, setSpeaking] = useState(false);
  const [voiceEnabled, setVoiceEnabled] = useState(true);

  const recorderRef = useRef<MediaRecorder | null>(null);
  const audioStreamRef = useRef<MediaStream | null>(null);
  const audioChunksRef = useRef<Blob[]>([]);
  const messagesEndRef = useRef<HTMLDivElement>(null);
  const imageInputRef = useRef<HTMLInputElement>(null);

  const activeLocale = speechLocale === "custom" ? customLocale.trim() : speechLocale;
  const responseLanguage = getLanguageName(activeLocale);
  const ui = getAssistantUi(speechLocale === "custom" ? customLocale : speechLocale);
  const activeSectionLabel = getSectionLabel(activeSection, WORKSPACE_SECTIONS.find(section => section.id === activeSection)?.label ?? "AI Assistant", speechLocale === "custom" ? customLocale : speechLocale);

  useEffect(() => {
    checkHealth();
    return () => {
      if (recorderRef.current?.state === "recording") recorderRef.current.stop();
      audioStreamRef.current?.getTracks().forEach(track => track.stop());
      window.speechSynthesis?.cancel();
    };
  }, []);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, loading]);

  useEffect(() => {
    if (["azure", "infrastructure", "networking", "cost", "storage", "logs", "security", "backup", "iam", "reports"].includes(activeSection)) {
      void loadAzureInventory();
    }
  }, [activeSection]);

  useEffect(() => {
    if (activeSection === "security" && selectedSubscriptionId) void loadSecurityFindings();
    if (activeSection === "backup" && selectedSubscriptionId) void loadBackupInventory();
    if (activeSection === "cost" && selectedSubscriptionId) void loadCostReport();
    if (activeSection === "storage" && selectedSubscriptionId) void loadStorageAssessment();
    if (activeSection === "logs" && selectedSubscriptionId) void loadActivityLogs();
    if (activeSection === "iam" && selectedSubscriptionId) void loadIamData();
  }, [activeSection, selectedSubscriptionId, securitySubscriptionScope]);

  async function checkHealth() {
    try {
      const response = await fetch("/health");
      setApiStatus(response.ok ? "Connected" : "API unavailable");
    } catch {
      setApiStatus("Backend offline");
    }
  }

  async function loadAzureInventory(subscriptionId = selectedSubscriptionId) {
    setInventoryLoading(true);
    setInventoryError("");
    if (subscriptionId && subscriptionId !== selectedSubscriptionId) setAzureInventory(null);
    try {
      const query = subscriptionId ? `?subscription_id=${encodeURIComponent(subscriptionId)}` : "";
      const response = await fetch(`/api/azure/inventory${query}`);
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || `Azure inventory failed (HTTP ${response.status}).`);
      const inventory = data as AzureInventory;
      setAzureInventory(inventory);
      setSelectedSubscriptionId(inventory.active_subscription_id);
    } catch (err) {
      setInventoryError(err instanceof Error ? err.message : "Could not load Azure inventory.");
    } finally {
      setInventoryLoading(false);
    }
  }

  async function runVmRca() {
    if (!azureInventory || !rcaVmId) return;
    setRcaLoading(true);
    setRcaError("");
    setRcaResult(null);
    try {
      const query = new URLSearchParams({ subscription_id: azureInventory.active_subscription_id, resource_id: rcaVmId, hours: String(rcaHours) });
      const response = await fetch(`/api/azure/monitor/rca/vm?${query}`);
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || `RCA query failed (HTTP ${response.status}).`);
      setRcaResult(data);
    } catch (err) {
      setRcaError(err instanceof Error ? err.message : "Could not gather VM evidence.");
    } finally {
      setRcaLoading(false);
    }
  }

  async function loadSecurityFindings() {
    if (!selectedSubscriptionId) return;
    setSecurityLoading(true); setSecurityError(""); setSecurityIntel(null);
    try {
      const query = securitySubscriptionScope === "all" ? "" : `?subscription_id=${encodeURIComponent(selectedSubscriptionId)}`;
      const response = await fetch(`/api/azure/security/intelligence${query}`);
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || `Defender for Cloud query failed (HTTP ${response.status}).`);
      setSecurityIntel(data);
      const snapshot = { collected_at_utc: data.collected_at_utc, subscription_scope: securitySubscriptionScope === "all" ? "All accessible subscriptions" : selectedSubscriptionId, subscription_count: data.subscription_count, source_status: data.source_status, record_counts: Object.fromEntries(Object.entries(data.sources ?? {}).map(([key, rows]: [string, any]) => [key, Array.isArray(rows) ? rows.length : 0])) };
      let history = [snapshot];
      try {
        const prior = JSON.parse(localStorage.getItem("techops-security-investigation-history") ?? "[]");
        history = [snapshot, ...(Array.isArray(prior) ? prior : [])].slice(0, 50);
        localStorage.setItem("techops-security-investigation-history", JSON.stringify(history));
      } catch { /* Keep the current read-only snapshot usable when browser storage is disabled. */ }
      setSecurityHistory(history);
    } catch (err) { setSecurityError(err instanceof Error ? err.message : "Could not load Defender for Cloud evidence."); }
    finally { setSecurityLoading(false); }
  }

  async function loadBackupInventory() {
    if (!selectedSubscriptionId) return;
    setBackupLoading(true); setBackupError("");
    try {
      const response = await fetch(`/api/azure/backups?subscription_id=${encodeURIComponent(selectedSubscriptionId)}`);
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || `Backup query failed (HTTP ${response.status}).`);
      setBackupInventory(data);
    } catch (err) { setBackupError(err instanceof Error ? err.message : "Could not load backup inventory."); }
    finally { setBackupLoading(false); }
  }

  async function loadAppBackupHistory() {
    if (!azureInventory || !appBackupResourceId) return;
    setAppBackupLoading(true); setAppBackupError("");
    try {
      const query = new URLSearchParams({ subscription_id: azureInventory.active_subscription_id, resource_id: appBackupResourceId });
      const response = await fetch(`/api/azure/app-backups?${query}`);
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || `App backup query failed (HTTP ${response.status}).`);
      setAppBackupRows(data.backups ?? []);
    } catch (err) { setAppBackupError(err instanceof Error ? err.message : "Could not load app backup history."); }
    finally { setAppBackupLoading(false); }
  }

  async function loadCostReport() {
    if (!selectedSubscriptionId) return;
    if (!costFrom || !costTo) { setCostError("Select both cost date boundaries."); return; }
    setCostLoading(true); setCostError("");
    setCostReport(null);
    try {
      const start = new Date(`${costFrom}T00:00:00Z`);
      const end = new Date(`${costTo}T00:00:00Z`);
      if (start > end) throw new Error("The start date must be on or before the end date.");
      const periodDays = Math.round((end.getTime() - start.getTime()) / 86400000) + 1;
      const previousEnd = new Date(start.getTime() - 86400000);
      const previousStart = new Date(previousEnd.getTime() - (periodDays - 1) * 86400000);
      const formatDate = (value: Date) => value.toISOString().slice(0, 10);
      const query = new URLSearchParams({ subscription_id: selectedSubscriptionId, date_from: costFrom, date_to: costTo,
        comparison_from: formatDate(previousStart), comparison_to: formatDate(previousEnd) });
      const response = await fetch(`/api/azure/cost/actual?${query}`);
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || `Cost query failed (HTTP ${response.status}).`);
      setCostReport(data as CostReport);
    } catch (err) { setCostError(err instanceof Error ? err.message : "Could not retrieve actual Azure cost."); }
    finally { setCostLoading(false); }
  }

  async function loadStorageAssessment() {
    if (!selectedSubscriptionId) return;
    setStorageLoading(true); setStorageError("");
    try {
      const query = new URLSearchParams({ subscription_id: selectedSubscriptionId });
      const response = await fetch(`/api/azure/storage/configuration?${query}`);
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || `Storage assessment failed (HTTP ${response.status}).`);
      setStorageAssessment(data as StorageAssessment);
    } catch (err) { setStorageError(err instanceof Error ? err.message : "Could not assess storage configuration."); }
    finally { setStorageLoading(false); }
  }

  async function loadActivityLogs() {
    if (!selectedSubscriptionId) return;
    setActivityLogLoading(true); setActivityLogError("");
    try {
      const query = new URLSearchParams({ subscription_id: selectedSubscriptionId, hours: String(activityLogHours) });
      if (activityLogSearch.trim()) query.set("search", activityLogSearch.trim());
      const response = await fetch(`/api/azure/monitor/activity-logs?${query}`);
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || `Activity Log query failed (HTTP ${response.status}).`);
      setActivityLogs(data as ActivityLogReport);
    } catch (err) { setActivityLogError(err instanceof Error ? err.message : "Could not query Azure Activity Logs."); }
    finally { setActivityLogLoading(false); }
  }

  async function loadIamData(view = iamView) {
    if (!selectedSubscriptionId) return;
    setIamLoading(true); setIamError(""); setIamData(null);
    const query = new URLSearchParams({ subscription_id: selectedSubscriptionId });
    let endpoint = "/api/azure/iam/overview";
    if (view === "Entra ID Users" || view === "Guest & External Users" || view === "User-to-Resource Access Mapping") endpoint = `/api/azure/iam/users?${query}&limit=1000`;
    else if (view === "Groups & Memberships") endpoint = `/api/azure/iam/groups?${query}`;
    else if (view === "Azure RBAC Role Assignments" || view === "Access Risk Assessment" || view === "IAM Reports") endpoint = `/api/azure/iam/rbac?${query}`;
    else if (view === "Privileged Access / PIM") endpoint = `/api/azure/iam/pim?${query}`;
    else if (view === "Service Principals & Managed Identities") endpoint = `/api/azure/iam/service-principals?${query}`;
    else if (view === "App Registrations") endpoint = `/api/azure/iam/applications?${query}`;
    else if (view === "Conditional Access & MFA") endpoint = `/api/azure/iam/conditional-access?${query}`;
    else if (view === "Sign-in & Audit Logs") endpoint = `/api/azure/iam/${iamAuditKind}?${query}&days=${iamAuditDays}&limit=100`;
    try {
      const response = await fetch(endpoint);
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || `IAM query failed (HTTP ${response.status}).`);
      setIamData(previous => ({ ...(previous ?? {}), ...data }));
      if (Array.isArray(data.users)) setIamUsers(data.users);
      if (Array.isArray(data.groups)) setIamGroups(data.groups);
      if (view === "Entra ID Users" || view === "User-to-Resource Access Mapping" || view === "Conditional Access & MFA") {
        const users = data.users ?? [];
        if (users.length && !users.some((user: IamRow) => user.id === iamUserId)) setIamUserId(String(users[0].id ?? ""));
      }
      if (view === "Groups & Memberships") {
        const groups = data.groups ?? [];
        if (groups.length && !groups.some((group: IamRow) => group.id === iamGroupId)) setIamGroupId(String(groups[0].id ?? ""));
      }
    } catch (err) { setIamError(err instanceof Error ? err.message : "Could not load IAM evidence."); }
    finally { setIamLoading(false); }
  }

  async function loadIamUserAccess() {
    if (!selectedSubscriptionId || !iamUserId) return;
    setIamLoading(true); setIamError("");
    try {
      const query = new URLSearchParams({ subscription_id: selectedSubscriptionId });
      const response = await fetch(`/api/azure/iam/users/${encodeURIComponent(iamUserId)}/access?${query}`);
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || `Access mapping failed (HTTP ${response.status}).`);
      setIamData(previous => ({ ...(previous ?? {}), ...data }));
    } catch (err) { setIamError(err instanceof Error ? err.message : "Could not map user access."); }
    finally { setIamLoading(false); }
  }

  async function loadIamGroupMembers() {
    if (!selectedSubscriptionId || !iamGroupId) return;
    setIamLoading(true); setIamError("");
    try {
      const query = new URLSearchParams({ subscription_id: selectedSubscriptionId });
      const response = await fetch(`/api/azure/iam/groups/${encodeURIComponent(iamGroupId)}/members?${query}`);
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || `Group membership query failed (HTTP ${response.status}).`);
      setIamData(previous => ({ ...(previous ?? {}), ...data }));
    } catch (err) { setIamError(err instanceof Error ? err.message : "Could not load group members."); }
    finally { setIamLoading(false); }
  }

  async function loadIamUserMethods() {
    if (!selectedSubscriptionId || !iamUserId) return;
    setIamLoading(true); setIamError("");
    try {
      const query = new URLSearchParams({ subscription_id: selectedSubscriptionId });
      const response = await fetch(`/api/azure/iam/users/${encodeURIComponent(iamUserId)}/authentication-methods?${query}`);
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || `Authentication method query failed (HTTP ${response.status}).`);
      setIamData(previous => ({ ...(previous ?? {}), ...data }));
    } catch (err) { setIamError(err instanceof Error ? err.message : "Could not load authentication methods."); }
    finally { setIamLoading(false); }
  }

  async function loadIamUserGroups() {
    if (!selectedSubscriptionId || !iamUserId) return;
    setIamLoading(true); setIamError("");
    try {
      const query = new URLSearchParams({ subscription_id: selectedSubscriptionId });
      const response = await fetch(`/api/azure/iam/users/${encodeURIComponent(iamUserId)}/groups?${query}`);
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || `Group membership query failed (HTTP ${response.status}).`);
      setIamData(previous => ({ ...(previous ?? {}), ...data }));
    } catch (err) { setIamError(err instanceof Error ? err.message : "Could not load user groups."); }
    finally { setIamLoading(false); }
  }

  function securityRowsForView(): Record<string, any>[] {
    const sources = securityIntel?.sources ?? {};
    let rows: Record<string, any>[] = [];
    if (securityView === "Security Posture") rows = sources.secure_score_controls ?? [];
    else if (securityView === "Secure Score") rows = sources.secure_scores ?? [];
    else if (securityView === "Security Recommendations") rows = (sources.assessments ?? []).filter((row: any) => String(row.status).toLowerCase() === "unhealthy");
    else if (securityView === "Security Alerts") rows = sources.alerts ?? [];
    else if (securityView === "Security Incidents") rows = sources.incidents ?? [];
    else if (securityView === "Attack Path Analysis") rows = sources.attack_paths ?? [];
    else if (securityView === "Vulnerability Assessment") rows = (sources.assessments ?? []).filter((row: any) => `${(row.categories ?? []).join(" ")} ${row.name ?? ""} ${row.description ?? ""} ${row.assessment_key ?? ""}`.toLowerCase().includes("vulnerab"));
    else if (securityView === "Security Inventory") rows = sources.resource_inventory ?? [];
    else if (securityView === "Regulatory Compliance") rows = [...(sources.compliance_standards ?? []), ...(sources.compliance_controls ?? [])];
    else if (["Workload Protections", "Network Security", "Data and AI Security", "Sensitive Data Discovery", "Data Threat Detection", "DevOps Security"].includes(securityView)) {
      const needle = securityView === "Network Security" ? "network" : securityView === "DevOps Security" ? "devops" : securityView === "Workload Protections" ? "workload" : securityView === "Data and AI Security" || securityView === "Sensitive Data Discovery" || securityView === "Data Threat Detection" ? "data" : "";
      rows = (sources.assessments ?? []).filter((row: any) => (row.categories ?? []).join(" ").toLowerCase().includes(needle));
    } else if (securityView === "Defender Coverage") rows = [...(sources.defender_plans ?? []), ...Object.entries(securityIntel?.source_status ?? {}).map(([source, status]) => ({ source, ...(status as Record<string, unknown>) }))];
    else if (["Security Risk Assessment", "Remediation Management"].includes(securityView)) rows = (sources.assessments ?? []).filter((row: any) => String(row.status).toLowerCase() === "unhealthy");
    else if (securityView === "Security Reports") rows = Object.entries(sources).flatMap(([source, records]: [string, any]) => (Array.isArray(records) ? records.map(row => ({ source, ...row })) : []));
    else if (securityView === "Security Investigation History") rows = securityHistory;
    else if (securityView === "Cloud Security Explorer" || securityView === "Environment Settings") rows = [];
    const needle = securitySearch.trim().toLowerCase();
    const groupFromResource = (value: unknown) => String(value ?? "").match(/\/resourceGroups\/([^/]+)/i)?.[1] ?? "";
    const typeFromResource = (value: unknown) => { const id = String(value ?? ""); const index = id.toLowerCase().indexOf("/providers/"); return index < 0 ? "" : id.slice(index + 11).split("/").slice(0, 2).join("/"); };
    return rows.filter(row => {
      const resourceId = row.resource_id ?? row.id;
      const subscription = row.subscription_id ?? String(resourceId ?? "").match(/\/subscriptions\/([^/]+)/i)?.[1] ?? "";
      const resourceGroup = row.resource_group ?? groupFromResource(resourceId);
      const resourceType = row.type ?? row.resource_type ?? typeFromResource(resourceId);
      const status = String(row.status ?? row.state ?? "Unknown");
      return (!needle || JSON.stringify(row).toLowerCase().includes(needle))
        && (securitySeverity === "All" || String(row.normalized_severity ?? row.source_severity ?? row.severity ?? "Unknown / Unclassified").toLowerCase() === securitySeverity.toLowerCase())
        && (securitySubscriptionFilter === "All" || String(subscription).toLowerCase() === securitySubscriptionFilter.toLowerCase())
        && (securityResourceGroupFilter === "All" || String(resourceGroup).toLowerCase() === securityResourceGroupFilter.toLowerCase())
        && (securityResourceTypeFilter === "All" || String(resourceType).toLowerCase() === securityResourceTypeFilter.toLowerCase())
        && (securityStatusFilter === "All" || status.toLowerCase() === securityStatusFilter.toLowerCase());
    });
  }

  function securitySeverityClass(value: unknown): string {
    const normalized = String(value ?? "").toLowerCase();
    return ["critical", "high", "medium", "low", "informational"].includes(normalized) ? `severity-${normalized}` : "severity-unknown";
  }

  function securityColumnsForView(): string[] {
    const rows = securityRowsForView().slice(0, 500);
    const keys = new Set(rows.flatMap(row => Object.keys(row)));
    const preferred = ["name", "source_severity", "normalized_severity", "status", "subscription_name", "subscription_id", "resource_name", "service_name", "resource_group", "resource_type", "resource_id", "description"];
    return [...preferred.filter(key => keys.has(key)), ...[...keys].filter(key => !preferred.includes(key))];
  }

  async function exportSecurityReport(format: "xlsx" | "csv" | "pdf" | "all") {
    if (!selectedSubscriptionId) return;
    setSecurityError("");
    try {
      const query = new URLSearchParams({ format });
      if (securitySubscriptionScope !== "all") query.set("subscription_id", selectedSubscriptionId);
      const response = await fetch(`/api/reports/defender?${query}`);
      if (!response.ok) { const data = await response.json().catch(() => ({})); throw new Error(data.detail || `Security report failed (HTTP ${response.status}).`); }
      const disposition = response.headers.get("Content-Disposition") ?? "";
      const filename = disposition.match(/filename="?([^";]+)"?/i)?.[1] ?? `defender-security-assessment-${format}.${format === "all" || format === "csv" ? "zip" : format}`;
      const url = URL.createObjectURL(await response.blob());
      const link = document.createElement("a"); link.href = url; link.download = filename; link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 3000);
    } catch (err) { setSecurityError(err instanceof Error ? err.message : "Could not create the Defender report."); }
  }

  function investigateSecurityRecord(row: Record<string, any>) {
    if (provider !== "ollama") {
      setSecurityError("Security evidence remains local. Select Ollama (Local) before sending a Defender record to chat for investigation.");
      return;
    }
    setSecurityError("");
    openAssistant(`Investigate this live Defender for Cloud record. Treat the attached record as evidence, separate confirmed data from possible impact, retrieve related current Defender evidence, and give read-only validation and remediation guidance. Do not claim an incident or business impact unless the returned evidence confirms it. Record: ${JSON.stringify(row)}`);
  }

  function securityResourceContext(row: Record<string, any>) {
    const resourceId = typeof row.resource_id === "string" ? row.resource_id : typeof row.id === "string" ? row.id : "";
    const parts = resourceId.split("/").filter(Boolean);
    const lower = parts.map(part => part.toLowerCase());
    const groupIndex = lower.indexOf("resourcegroups");
    const providerIndex = lower.indexOf("providers");
    const derivedGroup = groupIndex >= 0 ? parts[groupIndex + 1] : "";
    const type = providerIndex >= 0 ? parts.slice(providerIndex + 1, providerIndex + 3).join("/") : "";
    const derivedName = providerIndex >= 0 ? parts[providerIndex + 3] : "";
    return {
      resourceName: row.resource_name || derivedName || row.compromised_entity || "",
      resourceGroup: row.resource_group || derivedGroup || "",
      resourceType: row.resource_type || type || "",
      service: row.service_name || row.detection_source || row.service_source || type || "",
      subscription: row.subscription_name || row.subscription_id || (lower.includes("subscriptions") ? parts[lower.indexOf("subscriptions") + 1] : ""),
    };
  }

  function showSecurityRecord(row: Record<string, any>) {
    const resource = securityResourceContext(row);
    setSecuritySelectedRecord({ ...row, ...resource });
  }

  function saveChatResponseAsReport(message: Message, index: number) {
    const previousUserMessage = [...messages.slice(0, index)].reverse().find(item => item.role === "user");
    const questionText = message.question ?? previousUserMessage?.content ?? "Chat response";
    const collectedAt = new Date().toISOString();
    setGeneratedReport({ title: "AI Assistant Response", collectedAt, rows: [{ question: questionText, answer: message.content }], metadata: { data_source: "TechOps AI chat response", collected_at: collectedAt, reporting_period: "Conversation response", read_only: true }, limitations: ["This export captures the assistant response and question as shown in chat. Treat it as guidance; validate environment-specific findings against the source reports and Azure evidence before acting."] });
    setActiveSection("reports");
  }
  function openAssistant(prompt?: string) {
    setActiveSection("assistant");
    if (prompt) setQuestion(prompt);
  }

  function downloadInventoryReport() {
    if (!azureInventory) return;
    const escapeCsv = (value: unknown) => `"${String(value ?? "").replaceAll('"', '""')}"`;
    const rows: unknown[][] = [
      ["Resource type", "Name", "Resource group", "Location", "Status or size"],
      ...azureInventory.resource_groups.map(group => ["Resource group", group.name, "", group.location, ""]),
      ...azureInventory.virtual_machines.map(vm => ["Virtual machine", vm.name, vm.resource_group, vm.location, `${vm.power_state}; ${vm.vm_size ?? "size unavailable"}`]),
      ...azureInventory.network_interfaces.map(resource => ["Network interface", resource.name, resource.resource_group, resource.location, ""]),
      ...azureInventory.network_security_groups.map(resource => ["Network security group", resource.name, resource.resource_group, resource.location, ""]),
      ...[...(azureInventory.virtual_networks ?? []), ...(azureInventory.firewalls ?? []), ...(azureInventory.application_gateways ?? []), ...(azureInventory.sql_servers ?? []), ...(azureInventory.storage_accounts ?? []), ...(azureInventory.app_services ?? []), ...(azureInventory.function_apps ?? [])].map(resource => [resourceLabel(resource), resource.name, resource.resource_group, resource.location, ""]),
    ];
    const csv = rows.map(row => row.map(escapeCsv).join(",")).join("\r\n");
    const downloadUrl = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
    const link = document.createElement("a");
    link.href = downloadUrl;
    link.download = `techops-azure-inventory-${new Date().toISOString().slice(0, 10)}.csv`;
    link.click();
    URL.revokeObjectURL(downloadUrl);
  }

  async function generateCentralReport() {
    if (!selectedSubscriptionId) return;
    setReportLoading(true); setReportError(""); setGeneratedReport(null);
    try {
      const query = new URLSearchParams({ subscription_id: selectedSubscriptionId });
      let endpoint = `/api/azure/inventory?${query}`;
      const reportHours = Math.min(168, Math.max(1, Math.ceil((new Date(costTo).getTime() - new Date(costFrom).getTime()) / 3600000) || 24));
      if (reportModule === "Cost & Billing") { query.set("date_from", costFrom); query.set("date_to", costTo); endpoint = `/api/azure/cost/actual?${query}`; }
      else if (reportModule === "Storage Configuration") endpoint = `/api/azure/storage/configuration?${query}`;
      else if (reportModule === "Logs Analysis") endpoint = `/api/azure/monitor/activity-logs?${query}&hours=${reportHours}`;
      else if (reportModule === "Security") endpoint = `/api/azure/security/assessments?${query}`;
      else if (reportModule === "Backup & Restore") endpoint = `/api/azure/backups?${query}`;
      else if (reportModule === "Identity & Access Management") endpoint = `/api/azure/iam/rbac?${query}`;
      else if (reportModule === "VM Incident RCA") {
        if (!rcaVmId) throw new Error("Select a VM for the incident RCA report.");
        endpoint = `/api/azure/monitor/rca/vm?${query}&resource_id=${encodeURIComponent(rcaVmId)}&hours=${rcaHours}`;
      } else if (reportModule === "App Service Backup History") {
        if (!appBackupResourceId) throw new Error("Select an App Service or Function App for its backup history report.");
        endpoint = `/api/azure/app-backups?${query}&resource_id=${encodeURIComponent(appBackupResourceId)}`;
      }
      const response = await fetch(endpoint);
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || `Report evidence query failed (HTTP ${response.status}).`);
      const asRows = (key: string, values: unknown[]) => values.map(value => ({ record_type: key.replaceAll("_", " "), ...(typeof value === "object" && value !== null ? value as Record<string, unknown> : { value }) }));
      let rows: Record<string, unknown>[] = [];
      let source = "Azure Resource Manager inventory";
      let limitations: string[] = [];
      if (["Azure Operations", "Infrastructure", "Networking"].includes(reportModule)) {
        const groups = reportModule === "Infrastructure" ? ["virtual_machines", "app_services", "function_apps", "sql_servers"] : reportModule === "Networking" ? ["network_interfaces", "network_security_groups", "virtual_networks", "firewalls", "application_gateways"] : Object.keys(data).filter(key => Array.isArray(data[key]));
        rows = groups.flatMap(key => asRows(key, Array.isArray(data[key]) ? data[key] : []));
        source = "Azure Resource Manager subscription inventory";
        limitations = ["Inventory includes resource types returned by the current inventory collector; it does not establish health, utilization, dependencies, or complete service coverage."];
      } else if (reportModule === "Cost & Billing") {
        rows = [...asRows("currency_totals", Object.entries(data.totals_by_currency ?? {}).map(([currency, cost]) => ({ currency, cost, value_type: "Actual cost total" }))), ...asRows("daily_cost", data.daily_by_currency ?? []), ...asRows("top_resources", data.top_resources ?? [])];
        source = String(data.data_source ?? "Azure Cost Management actual cost query");
        limitations = [data.billing_latency_note, data.currency_handling].filter(Boolean);
        if (data.estimate) limitations.push("Some values are estimates; review value_type and source fields before treating them as billed actuals.");
      } else if (reportModule === "Storage Configuration") {
        rows = [...asRows("storage_accounts", data.accounts ?? []), ...asRows("assessment_failures", data.failures ?? [])];
        source = String(data.data_source ?? "Azure Resource Manager storage configuration assessment");
        limitations = [...(data.limitations ?? []), "This report does not enumerate blob/file contents or calculate capacity unless the source API supplies it."];
      } else if (reportModule === "Logs Analysis") {
        rows = asRows("activity_log_event", data.events ?? []); source = String(data.data_source ?? "Azure Activity Log");
        limitations = ["This report covers Azure control-plane Activity Logs only; it does not query guest, application, or Log Analytics workspace logs."];
      } else if (reportModule === "Security") {
        rows = asRows("defender_assessment", data.findings ?? []); source = String(data.source ?? "Microsoft Defender for Cloud assessments");
        limitations = ["Contains returned unhealthy assessments only; absence of findings does not establish that the subscription is vulnerability-free."];
      } else if (reportModule === "Backup & Restore") {
        rows = asRows("protected_item", data.protected_items ?? []); source = "Azure Recovery Services backup inventory";
        limitations = ["Includes protected items returned by accessible vaults. It does not prove restore capability without a successful restore test.", ...(data.partial ? ["Some vaults could not be read; this report is partial."] : [])];
      } else if (reportModule === "VM Incident RCA") {
        rows = asRows("vm_incident_triage", [data]); source = (data.evidence_sources ?? ["Azure Monitor and Azure Activity Log"]).join("; ");
        limitations = [String(data.note ?? "Evidence-based triage only; validate with workload and guest OS data before remediation.")];
      } else if (reportModule === "App Service Backup History") {
        rows = asRows("app_backup", Array.isArray(data) ? data : data.backups ?? []); source = "Azure App Service backup history";
        limitations = ["Backup metadata only. Restore success and recoverability require an isolated restore test."];
      } else {
        rows = asRows("azure_rbac_assignment", data.role_assignments ?? []); source = String(data.source ?? "Azure Resource Manager RBAC assignments");
        limitations = [...(data.limitations ?? []), "This report lists Azure RBAC control-plane assignments only. It is not a complete effective-access evaluation and does not include Entra users unless Graph data is separately collected."];
      }
      if (!rows.length) limitations.push("No rows were returned by the selected source for this scope and period; this does not prove the underlying service has no data.");
      const collectedAt = String(data.collected_at_utc ?? data.collected_at ?? new Date().toISOString());
      const period: Record<string, string> = reportModule === "Cost & Billing" ? { reporting_period_from: costFrom, reporting_period_to: costTo } : reportModule === "Logs Analysis" ? { reporting_period_from: new Date(new Date(collectedAt).getTime() - reportHours * 3600000).toISOString(), reporting_period_to: collectedAt } : { reporting_period: "Point-in-time snapshot" };
      const report: GeneratedReport = { title: `${reportModule} Report`, collectedAt, rows, metadata: { subscription_id: selectedSubscriptionId, ...period, data_source: source, record_count: rows.length, read_only: true }, limitations };
      setGeneratedReport(report);
    } catch (err) { setReportError(err instanceof Error ? err.message : "Could not generate the report from Azure evidence."); }
    finally { setReportLoading(false); }
  }

  function filteredCentralReportRows() {
    if (!generatedReport) return [];
    const needle = reportSearch.trim().toLowerCase();
    return generatedReport.rows.filter(row => {
      const group = String(row.resource_group ?? row.resourceGroup ?? "");
      const type = String(row.record_type ?? row.resource_type ?? row.type ?? "");
      const region = String(row.location ?? row.region ?? "");
      return (!needle || JSON.stringify(row).toLowerCase().includes(needle))
        && (!reportResourceGroup || group === reportResourceGroup)
        && (!reportResourceType || type === reportResourceType)
        && (!reportRegion || region === reportRegion);
    });
  }

  function exportCentralReportCsv() {
    if (!generatedReport) return;
    const period = generatedReport.metadata.reporting_period_from ? `${generatedReport.metadata.reporting_period_from} to ${generatedReport.metadata.reporting_period_to}` : String(generatedReport.metadata.reporting_period ?? "");
    const metadata = { report_name: generatedReport.title, subscription_id: generatedReport.metadata.subscription_id ?? "", data_source: generatedReport.metadata.data_source ?? "", collected_at: generatedReport.collectedAt, reporting_period: period, filtered_record_count: filteredCentralReportRows().length };
    const rows: Record<string, unknown>[] = filteredCentralReportRows().map(row => ({ ...metadata, ...row }));
    const headers = Array.from(new Set(rows.flatMap(row => Object.keys(row))));
    const cell = (value: unknown) => typeof value === "object" && value !== null ? JSON.stringify(value) : String(value ?? "");
    const quote = (value: unknown) => `"${cell(value).replaceAll('"', '""')}"`;
    const content = [headers.map(quote).join(","), ...rows.map(row => headers.map(key => quote(row[key])).join(","))].join("\r\n");
    const link = document.createElement("a"); link.href = URL.createObjectURL(new Blob([content], { type: "text/csv;charset=utf-8" })); link.download = `techops-${generatedReport.title.toLowerCase().replace(/[^a-z0-9]+/g, "-")}-${new Date().toISOString().slice(0, 10)}.csv`; link.click(); window.setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }

  async function exportCentralReportXlsx() {
    if (!generatedReport) return;
    setReportError("");
    try {
      const response = await fetch("/api/reports/xlsx", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ report_name: generatedReport.title, metadata: { ...generatedReport.metadata, collected_at: generatedReport.collectedAt, filtered_record_count: filteredCentralReportRows().length, applied_filters: `group=${reportResourceGroup || "all"}; type=${reportResourceType || "all"}; region=${reportRegion || "all"}; search=${reportSearch || "none"}`, limitations: generatedReport.limitations.join(" | ") }, rows: filteredCentralReportRows() }) });
      if (!response.ok) { const data = await response.json().catch(() => ({})); throw new Error(data.detail || `Excel export failed (HTTP ${response.status}).`); }
      const link = document.createElement("a"); link.href = URL.createObjectURL(await response.blob()); link.download = `techops-${generatedReport.title.toLowerCase().replace(/[^a-z0-9]+/g, "-")}-${new Date().toISOString().slice(0, 10)}.xlsx`; link.click(); window.setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    } catch (err) { setReportError(err instanceof Error ? err.message : "Could not export the Excel workbook."); }
  }

  function exportCentralReportPdf() {
    if (!generatedReport) return;
    const printWindow = window.open("", "_blank");
    if (!printWindow) { setReportError("Allow pop-ups to open the report, then choose Save as PDF in the print dialog."); return; }
    const escape = (value: unknown) => String(value ?? "").replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
    const period = generatedReport.metadata.reporting_period_from ? `${generatedReport.metadata.reporting_period_from} to ${generatedReport.metadata.reporting_period_to}` : String(generatedReport.metadata.reporting_period ?? "");
    const metadata = { report_name: generatedReport.title, subscription_id: generatedReport.metadata.subscription_id ?? "", data_source: generatedReport.metadata.data_source ?? "", collected_at: generatedReport.collectedAt, reporting_period: period };
    const rows: Record<string, unknown>[] = generatedReport.rows.map(row => ({ ...metadata, ...row }));
    const headers = Array.from(new Set(rows.flatMap(row => Object.keys(row))));
    const cell = (value: unknown) => typeof value === "object" && value !== null ? JSON.stringify(value) : String(value ?? "");
    const table = `<table><thead><tr>${headers.map(key => `<th>${escape(key.replaceAll("_", " "))}</th>`).join("")}</tr></thead><tbody>${filteredCentralReportRows().map(row => `<tr>${headers.map(key => `<td>${escape(cell(row[key]))}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
    printWindow.opener = null;
    printWindow.document.write(`<!doctype html><html><head><meta charset="utf-8"><title>${escape(generatedReport.title)}</title><style>body{font:11px Arial;margin:24px;color:#172033}h1{font-size:20px}.meta{line-height:1.6;color:#455268}table{border-collapse:collapse;width:100%;font-size:8px;table-layout:fixed;word-break:break-word}th,td{border:1px solid #9aa5b5;padding:4px;text-align:left}th{background:#e7edf5}li{margin:4px 0}@media print{thead{display:table-header-group}tr{break-inside:avoid}}</style></head><body><h1>${escape(generatedReport.title)}</h1><div class="meta">Subscription: ${escape(generatedReport.metadata.subscription_id)}<br>Source: ${escape(generatedReport.metadata.data_source)}<br>Collected: ${escape(generatedReport.collectedAt)}<br>Period: ${escape(generatedReport.metadata.reporting_period_from ? `${generatedReport.metadata.reporting_period_from} to ${generatedReport.metadata.reporting_period_to}` : generatedReport.metadata.reporting_period)}<br>Records: ${generatedReport.rows.length}</div>${table}<h2>Coverage and limitations</h2><ul>${generatedReport.limitations.map(item => `<li>${escape(item)}</li>`).join("")}</ul><script>window.onload=()=>window.print()</script></body></html>`);
    printWindow.document.close();
  }
  function iamRowsFor(view: IamView, data: Record<string, any> | null): IamRow[] {
    if (!data) return [];
    if (view === "IAM Overview") return Object.entries(data.counts ?? {}).map(([name, value]) => ({ metric: name, value }));
    if (view === "Entra ID Users") return data.users ?? [];
    if (view === "Groups & Memberships") return data.members ?? data.groups ?? [];
    if (view === "Azure RBAC Role Assignments") return data.role_assignments ?? [];
    if (view === "User-to-Resource Access Mapping") return data.resources ?? data.role_assignments ?? [];
    if (view === "Privileged Access / PIM") return [
      ...(data.active ?? []).map((row: IamRow) => ({ ...row, schedule_state: "Active" })),
      ...(data.eligible ?? []).map((row: IamRow) => ({ ...row, schedule_state: "Eligible" })),
    ];
    if (view === "Service Principals & Managed Identities" || view === "App Registrations") return data.objects ?? [];
    if (view === "Guest & External Users") return (data.users ?? []).filter((row: IamRow) => String(row.userType ?? "").toLowerCase() === "guest");
    if (view === "Sign-in & Audit Logs") return data.records ?? [];
    if (view === "Conditional Access & MFA") return data.methods ?? data.policies ?? [];
    if (view === "Access Risk Assessment") return (data.role_assignments ?? []).filter((row: IamRow) => /owner|user access administrator|global administrator|privileged role administrator/i.test(String(row.role_name ?? "")));
    if (view === "IAM Reports") {
      if (iamReportKind === "User Access Inventory") return data.users ?? [];
      if (iamReportKind === "Guest User Access Report") return (data.users ?? []).filter((row: IamRow) => String(row.userType ?? "").toLowerCase() === "guest");
      if (iamReportKind === "Privileged Access Report") return [
        ...(data.active ?? []).map((row: IamRow) => ({ ...row, schedule_state: "Active" })),
        ...(data.eligible ?? []).map((row: IamRow) => ({ ...row, schedule_state: "Eligible" })),
      ];
      if (iamReportKind === "Sign-in Report" || iamReportKind === "Entra ID Audit Report") return data.records ?? [];
    }
    return data.role_assignments ?? data.users ?? [];
  }

  function downloadIamReport(rows: IamRow[], format: "csv" | "html" | "excel" | "pdf") {
    if (!rows.length) return;
    const title = iamView.replaceAll("/", "-");
    const headers = Array.from(new Set(rows.flatMap(row => Object.keys(row))));
    const cell = (value: unknown) => typeof value === "object" && value !== null ? JSON.stringify(value) : String(value ?? "");
    const escape = (value: unknown) => cell(value).replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
    const table = `<table><thead><tr>${headers.map(header => `<th>${escape(header)}</th>`).join("")}</tr></thead><tbody>${rows.map(row => `<tr>${headers.map(header => `<td>${escape(row[header])}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
    const filename = `techops-iam-${title.toLowerCase().replace(/[^a-z0-9]+/g, "-")}-${new Date().toISOString().slice(0, 10)}`;
    if (format === "pdf") {
      const printWindow = window.open("", "_blank");
      if (!printWindow) { setIamError("Allow pop-ups to open the IAM report, then choose Save as PDF in the print dialog."); return; }
      printWindow.opener = null;
      printWindow.document.write(`<!doctype html><html><head><title>${escape(title)}</title><style>body{font:12px Arial;margin:28px;color:#18202b}h1{font-size:20px}table{border-collapse:collapse;width:100%;font-size:9px}th,td{border:1px solid #999;padding:5px;text-align:left;word-break:break-word}th{background:#eee}.meta{color:#555}</style></head><body><h1>${escape(title)}</h1><p class="meta">Subscription: ${escape(selectedSubscriptionId)} Â· Source: ${escape(dataSourceForIam(iamData))} Â· Collected: ${escape(iamData?.collected_at ?? "unknown")}</p>${table}</body></html>`);
      printWindow.document.close(); printWindow.focus(); printWindow.print();
      return;
    }
    const content = format === "csv"
      ? [headers.map(value => `"${value.replaceAll('"', '""')}"`).join(","), ...rows.map(row => headers.map(header => `"${cell(row[header]).replaceAll('"', '""')}"`).join(","))].join("\r\n")
      : `<!doctype html><html><head><meta charset="utf-8"><title>${escape(title)}</title></head><body><h1>${escape(title)}</h1><p>Subscription: ${escape(selectedSubscriptionId)} Â· Source: ${escape(dataSourceForIam(iamData))} Â· Collected: ${escape(iamData?.collected_at ?? "unknown")}</p>${table}</body></html>`;
    const mime = format === "csv" ? "text/csv;charset=utf-8" : format === "excel" ? "application/vnd.ms-excel;charset=utf-8" : "text/html;charset=utf-8";
    const extension = format === "excel" ? "xls" : format;
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([content], { type: mime })); link.download = `${filename}.${extension}`; link.click();
    window.setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }

  function dataSourceForIam(data: Record<string, any> | null): string {
    return Array.isArray(data?.sources) ? data.sources.join("; ") : String(data?.source ?? "Live Azure and Microsoft Graph read-only evidence");
  }

  function renderIamSection() {
    const rawRows = iamRowsFor(iamView, iamData);
    const needle = iamSearch.trim().toLowerCase();
    const rows = rawRows.filter(row => !needle || JSON.stringify(row).toLowerCase().includes(needle));
    const pageCount = Math.max(1, Math.ceil(rows.length / iamPageSize));
    const currentPage = Math.min(iamPage, pageCount);
    const visibleRows = rows.slice((currentPage - 1) * iamPageSize, currentPage * iamPageSize);
    const columns = Array.from(new Set(visibleRows.flatMap(row => Object.keys(row))));
    const reportView = ({
      "User Access Inventory": "Entra ID Users",
      "Azure RBAC Permissions Report": "Azure RBAC Role Assignments",
      "Guest User Access Report": "Guest & External Users",
      "Privileged Access Report": "Privileged Access / PIM",
      "Sign-in Report": "Sign-in & Audit Logs",
      "Entra ID Audit Report": "Sign-in & Audit Logs",
    } as Record<string, IamView>)[iamReportKind] ?? "Azure RBAC Role Assignments";

    return (
      <div className="iam-workspace">
        <div className="iam-subnav" role="tablist" aria-label="Identity and access management pages">
          {IAM_VIEWS.map(view => <button key={view} type="button" role="tab" aria-selected={iamView === view} className={`iam-tab ${iamView === view ? "active" : ""}`} onClick={() => { setIamView(view); setIamData(null); setIamSearch(""); setIamPage(1); if (selectedSubscriptionId) void loadIamData(view); }}>{view}</button>)}
        </div>
        <div className="inventory-panel">
          <div className="section-page-heading"><div><h3>{iamView}</h3><p>Read-only live evidence for the selected subscription and the currently signed-in Entra tenant.</p></div><button className="primary-action" onClick={() => void loadIamData(iamView)} disabled={!selectedSubscriptionId || iamLoading}>{iamLoading ? "Loading live IAM data..." : "Refresh IAM data"}</button></div>
          {iamError && <div className="error-message">{iamError}</div>}
          {iamLoading && <div className="section-notice">Querying Azure or Microsoft Graph. Response time depends on permissions, tenant size, and API throttling.</div>}
          {iamView === "Sign-in & Audit Logs" && <div className="section-actions"><label className="subscription-selector">Event type<select value={iamAuditKind} onChange={event => setIamAuditKind(event.target.value as "sign-ins" | "audit-logs")}><option value="sign-ins">Sign-in events</option><option value="audit-logs">Directory audit events</option></select></label><label className="subscription-selector">Lookback days<select value={iamAuditDays} onChange={event => setIamAuditDays(Number(event.target.value))}>{[1, 7, 14, 30].map(days => <option key={days} value={days}>{days}</option>)}</select></label><button className="secondary-button" onClick={() => void loadIamData(iamView)} disabled={iamLoading}>Query selected period</button></div>}
          {iamView === "IAM Reports" && <div className="section-actions"><label className="subscription-selector">Report type<select value={iamReportKind} onChange={event => { setIamReportKind(event.target.value); if (event.target.value === "Entra ID Audit Report") setIamAuditKind("audit-logs"); else if (event.target.value === "Sign-in Report") setIamAuditKind("sign-ins"); }}>{["User Access Inventory", "Azure RBAC Permissions Report", "Guest User Access Report", "Privileged Access Report", "Sign-in Report", "Entra ID Audit Report"].map(kind => <option key={kind}>{kind}</option>)}</select></label><button className="secondary-button" onClick={() => void loadIamData(reportView)} disabled={iamLoading}>Load report evidence</button></div>}
          {iamView === "User-to-Resource Access Mapping" && <div className="section-actions"><label className="subscription-selector">Entra user<select value={iamUserId} onChange={event => setIamUserId(event.target.value)}><option value="">Select a user</option>{iamUsers.map(user => <option key={String(user.id)} value={String(user.id)}>{String(user.displayName ?? user.userPrincipalName ?? user.id)} Â· {String(user.userPrincipalName ?? "")}</option>)}</select></label><button className="secondary-button" onClick={() => void loadIamUserAccess()} disabled={!iamUserId || iamLoading}>Map visible RBAC access</button></div>}
          {iamView === "Entra ID Users" && iamUsers.length > 0 && <div className="section-actions"><label className="subscription-selector">User groups<select value={iamUserId} onChange={event => setIamUserId(event.target.value)}>{iamUsers.map(user => <option key={String(user.id)} value={String(user.id)}>{String(user.displayName ?? user.userPrincipalName ?? user.id)}</option>)}</select></label><button className="secondary-button" onClick={() => void loadIamUserGroups()} disabled={!iamUserId || iamLoading}>Load transitive group memberships</button></div>}
          {iamView === "Groups & Memberships" && iamGroups.length > 0 && <div className="section-actions"><label className="subscription-selector">Group members<select value={iamGroupId} onChange={event => setIamGroupId(event.target.value)}>{iamGroups.map(group => <option key={String(group.id)} value={String(group.id)}>{String(group.displayName ?? group.id)}</option>)}</select></label><button className="secondary-button" onClick={() => void loadIamGroupMembers()} disabled={!iamGroupId || iamLoading}>Load group members</button></div>}
          {iamView === "Conditional Access & MFA" && iamUsers.length > 0 && <div className="section-actions"><label className="subscription-selector">User authentication methods<select value={iamUserId} onChange={event => setIamUserId(event.target.value)}>{iamUsers.map(user => <option key={String(user.id)} value={String(user.id)}>{String(user.displayName ?? user.userPrincipalName ?? user.id)}</option>)}</select></label><button className="secondary-button" onClick={() => void loadIamUserMethods()} disabled={!iamUserId || iamLoading}>Read registered methods</button></div>}
          {iamView === "IAM Overview" && iamData?.counts && <div className="inventory-cards">{Object.entries(iamData.counts).map(([label, value]) => <div className="inventory-card" key={label}><span>{label.replaceAll("_", " ")}</span><strong>{String(value)}</strong></div>)}</div>}
          {iamView === "User-to-Resource Access Mapping" && iamData?.complete_effective_access === false && <div className="section-notice">Partial control-plane evidence only. Deny assignments, management-group roles, PIM eligibility, data-plane and service-specific access are not fully evaluated.</div>}
          {iamView === "Access Risk Assessment" && <div className="section-notice">Elevated-role assignments below are review signals from returned Azure RBAC evidence; they are not a complete risk or effective-access verdict.</div>}
          {iamData && <>
            <div className="iam-table-toolbar"><label className="subscription-selector">Search returned evidence<input aria-label="Search IAM evidence" value={iamSearch} onChange={event => { setIamSearch(event.target.value); setIamPage(1); }} placeholder="Name, UPN, role, IP, operation or ID" /></label><label className="subscription-selector">Rows per page<select value={iamPageSize} onChange={event => { setIamPageSize(Number(event.target.value)); setIamPage(1); }}><option value={25}>25</option><option value={50}>50</option><option value={100}>100</option><option value={250}>250</option></select></label></div>
            {rows.length ? <div className="inventory-table-wrap"><table className="inventory-table iam-table"><thead><tr>{columns.map(column => <th key={column}>{column.replaceAll("_", " ")}</th>)}</tr></thead><tbody>{visibleRows.map((row, index) => <tr key={String(row.id ?? row.assignment_id ?? index)}>{columns.map(column => <td key={column} className={/id|scope/i.test(column) ? "mono-cell" : undefined}>{typeof row[column] === "object" && row[column] !== null ? JSON.stringify(row[column]) : String(row[column] ?? "â€”")}</td>)}</tr>)}</tbody></table></div> : <p className="report-description">No rows were returned for this view or search. Check API access, query window, and coverage; an empty result does not prove an event or permission is absent.</p>}
            <div className="iam-pagination"><span>Page {currentPage} of {pageCount} Â· {rows.length} matching records</span><div><button className="secondary-button" onClick={() => setIamPage(Math.max(1, currentPage - 1))} disabled={currentPage <= 1}>Previous</button><button className="secondary-button" onClick={() => setIamPage(Math.min(pageCount, currentPage + 1))} disabled={currentPage >= pageCount}>Next</button></div></div>
            <p className="report-description">Source: {dataSourceForIam(iamData)} Â· Collected: {String(iamData.collected_at ?? "not reported")} Â· Subscription: {String(iamData.subscription_name ?? selectedSubscriptionId)} Â· Read-only</p>
            {(iamData.limitations ?? []).map((limitation: string, index: number) => <p className="report-description" key={index}>Limitation: {limitation}</p>)}
            {iamView === "IAM Reports" && rows.length > 0 && <div className="iam-export-actions"><button className="secondary-button" onClick={() => downloadIamReport(rows, "csv")}>Download CSV</button><button className="secondary-button" onClick={() => downloadIamReport(rows, "excel")}>Download Excel-compatible XLS</button><button className="secondary-button" onClick={() => downloadIamReport(rows, "html")}>Download HTML</button><button className="secondary-button" onClick={() => downloadIamReport(rows, "pdf")}>Print / Save as PDF</button></div>}
          </>}
        </div>
      </div>
    );
  }

  function renderSectionPage() {
    const section = WORKSPACE_SECTIONS.find(item => item.id === activeSection)!;
    const inventory = azureInventory;
    const subscriptionSelector = inventory && (
      <label className="subscription-selector">
        Subscription
        <select
          value={selectedSubscriptionId}
          onChange={event => {
            const value = event.target.value;
            setSelectedSubscriptionId(value);
            void loadAzureInventory(value);
          }}
        >
          {inventory.subscriptions.map(subscription => (
            <option key={subscription.subscription_id} value={subscription.subscription_id}>
              {subscription.name} Â· {subscription.state}
            </option>
          ))}
        </select>
      </label>
    );

    return (
      <div className="section-page">
        <div className="section-page-heading">
          <div>
            <div className="eyebrow">WORKSPACE</div>
            <h2>{section.label}</h2>
            <p>{section.description}</p>
          </div>
          <div className="section-actions">
            {subscriptionSelector}
            {activeSection !== "knowledge" && (
              <button className="secondary-button" onClick={() => void loadAzureInventory()} disabled={inventoryLoading}>
                {inventoryLoading ? "Loading..." : "â†» Refresh"}
              </button>
            )}
          </div>
        </div>

        {inventoryLoading && !inventory && <div className="section-notice">Loading Azure inventory...</div>}
        {inventoryError && (
          <div className="error-message section-error">
            {inventoryError} <button className="secondary-button" onClick={() => void loadAzureInventory()}>Try again</button>
          </div>
        )}

        {activeSection === "azure" && inventory && (
          <>
            <div className="inventory-cards">
              <div className="inventory-card"><span>Subscriptions</span><strong>{inventory.subscriptions.length}</strong></div>
              <div className="inventory-card"><span>Resource groups</span><strong>{inventory.resource_groups.length}</strong></div>
              <div className="inventory-card"><span>Virtual machines</span><strong>{inventory.virtual_machines.length}</strong></div>
              <div className="inventory-card"><span>Network resources</span><strong>{inventory.network_interfaces.length + inventory.network_security_groups.length + (inventory.virtual_networks?.length ?? 0) + (inventory.firewalls?.length ?? 0) + (inventory.application_gateways?.length ?? 0)}</strong></div>
              <div className="inventory-card"><span>Data and app resources</span><strong>{(inventory.sql_servers?.length ?? 0) + (inventory.storage_accounts?.length ?? 0) + (inventory.app_services?.length ?? 0) + (inventory.function_apps?.length ?? 0)}</strong></div>
            </div>
            <div className="inventory-panel">
              <h3>Subscriptions in your Azure CLI account</h3>
              <div className="inventory-table-wrap"><table className="inventory-table"><thead><tr><th>Name</th><th>Subscription ID</th><th>State</th><th>Selected</th></tr></thead><tbody>
                {inventory.subscriptions.map(subscription => (
                  <tr key={subscription.subscription_id}><td>{subscription.name}</td><td className="mono-cell">{subscription.subscription_id}</td><td>{subscription.state}</td><td>{subscription.subscription_id === inventory.active_subscription_id ? "Active" : ""}</td></tr>
                ))}
              </tbody></table></div>
            </div>
            <div className="inventory-panel">
              <h3>Resource groups</h3>
              <div className="inventory-table-wrap"><table className="inventory-table"><thead><tr><th>Name</th><th>Location</th></tr></thead><tbody>
                {inventory.resource_groups.map(group => <tr key={group.name}><td>{group.name}</td><td>{group.location ?? "â€”"}</td></tr>)}
              </tbody></table></div>
            </div>
            <div className="inventory-panel">
              <h3>Cloud service inventory</h3>
              <div className="inventory-table-wrap"><table className="inventory-table"><thead><tr><th>Resource type</th><th>Name</th><th>Resource group</th><th>Location</th><th>Helpdesk</th></tr></thead><tbody>
                {[...(inventory.virtual_networks ?? []), ...(inventory.firewalls ?? []), ...(inventory.application_gateways ?? []), ...(inventory.sql_servers ?? []), ...(inventory.storage_accounts ?? []), ...(inventory.app_services ?? []), ...(inventory.function_apps ?? [])].map(resource => <tr key={resource.resource_id}><td>{resourceLabel(resource)}</td><td>{resource.name}</td><td>{resource.resource_group ?? "â€”"}</td><td>{resource.location ?? "â€”"}</td><td><button className="secondary-button" onClick={() => openAssistant(`Help me troubleshoot ${resourceLabel(resource)} '${resource.name}' in resource group '${resource.resource_group ?? "unknown"}'. Resource ID: ${resource.resource_id}. Provide safe checks, likely causes, and a verification plan. Do not claim live inspection beyond the inventory metadata.`)}>Get help</button></td></tr>)}
              </tbody></table></div>
              <p className="report-description">Inventory reads Azure Resource Manager metadata only. It does not fetch secrets, database contents, or change resources.</p>
            </div>
          </>
        )}

        {activeSection === "infrastructure" && inventory && (
          <>
            <div className="inventory-cards">
              <div className="inventory-card"><span>Total VMs</span><strong>{inventory.virtual_machines.length}</strong></div>
              <div className="inventory-card"><span>Running</span><strong>{inventory.virtual_machines.filter(vm => vm.power_state.toLowerCase().includes("running")).length}</strong></div>
              <div className="inventory-card"><span>Stopped / deallocated</span><strong>{inventory.virtual_machines.filter(vm => /stopped|deallocated/i.test(vm.power_state)).length}</strong></div>
            </div>
            <div className="inventory-panel">
              <h3>Virtual machines</h3>
              <div className="inventory-table-wrap"><table className="inventory-table"><thead><tr><th>Name</th><th>Resource group</th><th>Location</th><th>Size</th><th>Power state</th><th>Helpdesk</th></tr></thead><tbody>
                {inventory.virtual_machines.map(vm => <tr key={`${vm.resource_group}-${vm.name}`}><td>{vm.name}</td><td>{vm.resource_group ?? "â€”"}</td><td>{vm.location ?? "â€”"}</td><td>{vm.vm_size ?? "â€”"}</td><td><span className="state-pill">{vm.power_state}</span></td><td><button className="secondary-button" onClick={() => openAssistant(`Troubleshoot Azure VM '${vm.name}' in '${vm.resource_group ?? "unknown"}'. Current inventory power state: ${vm.power_state}. Resource ID: ${vm.resource_id ?? "not available"}. Give safe diagnostic steps and likely causes; do not claim guest OS access.`)}>Get help</button></td></tr>)}
              </tbody></table></div>
            </div>
          </>
        )}

        {activeSection === "networking" && inventory && (
          <>
            <div className="inventory-cards">
              <div className="inventory-card"><span>Network interfaces</span><strong>{inventory.network_interfaces.length}</strong></div>
              <div className="inventory-card"><span>Network security groups</span><strong>{inventory.network_security_groups.length}</strong></div>
            </div>
            <div className="inventory-panel">
              <h3>Network interfaces</h3>
              <div className="inventory-table-wrap"><table className="inventory-table"><thead><tr><th>Name</th><th>Resource group</th><th>Location</th></tr></thead><tbody>
                {inventory.network_interfaces.map(resource => <tr key={resource.resource_id}><td>{resource.name}</td><td>{resource.resource_group ?? "â€”"}</td><td>{resource.location ?? "â€”"}</td></tr>)}
              </tbody></table></div>
            </div>
            <div className="inventory-panel">
              <h3>Network security groups</h3>
              <div className="inventory-table-wrap"><table className="inventory-table"><thead><tr><th>Name</th><th>Resource group</th><th>Location</th></tr></thead><tbody>
                {inventory.network_security_groups.map(resource => <tr key={resource.resource_id}><td>{resource.name}</td><td>{resource.resource_group ?? "â€”"}</td><td>{resource.location ?? "â€”"}</td></tr>)}
              </tbody></table></div>
            </div>
            <button className="primary-action" onClick={() => openAssistant("Help me troubleshoot an Azure networking issue. I can provide a resource name, subnet, NSG, or screenshot.")}>Ask AI about a network issue</button>
          </>
        )}

        {activeSection === "cost" && (
          <>
            <div className="inventory-panel">
              <div className="section-page-heading"><div><h3>Azure Cost Management Â· ActualCost</h3><p>Live billing data from the selected subscription. Amounts are shown in Azure-returned currencies and are not estimates.</p></div><button className="primary-action" onClick={() => void loadCostReport()} disabled={costLoading || !selectedSubscriptionId}>{costLoading ? "Loading billing data..." : "Refresh cost"}</button></div>
              <div className="section-actions"><label className="subscription-selector">From<input type="date" value={costFrom} onChange={event => setCostFrom(event.target.value)} /></label><label className="subscription-selector">To<input type="date" value={costTo} onChange={event => setCostTo(event.target.value)} /></label></div>
              {costError && <div className="error-message">{costError}</div>}
                {costReport && <><p className="report-description">Source: {costReport.data_source} Â· Period: {costReport.period.from} to {costReport.period.to} Â· Collected (UTC): {costReport.collected_at_utc} Â· Billing values may change as Azure finalizes usage, credits, and adjustments.</p>{costReport.partial && <div className="section-notice">The API continuation limit was reached. Totals reflect partial rows; refine the date range before using this result.</div>}
                <div className="inventory-cards">{Object.entries(costReport.totals_by_currency).map(([currency, amount]) => <div className="inventory-card" key={currency}><span>Actual cost Â· {currency}</span><strong>{displayCost(amount, currency)}</strong></div>)}{!Object.keys(costReport.totals_by_currency).length && <div className="section-notice">Azure returned no cost rows for this period. This does not prove that spend is zero; check billing scope, permissions, and billing-data latency.</div>}</div>
                {costReport.comparison_period && <div className="inventory-panel"><h3>Comparison with previous equal-length period ({costReport.comparison_period.from} to {costReport.comparison_period.to})</h3><div className="inventory-table-wrap"><table className="inventory-table"><thead><tr><th>Currency</th><th>Previous actual</th><th>Current actual</th><th>Change</th><th>Change %</th></tr></thead><tbody>{Object.entries(costReport.totals_by_currency).map(([currency, current]) => { const previous = costReport.comparison_totals_by_currency[currency]; const delta = previous == null ? null : current - previous; const percent = previous == null || previous === 0 ? null : (delta! / previous) * 100; return <tr key={currency}><td>{currency}</td><td>{previous == null ? "No comparable value" : displayCost(previous, currency)}</td><td>{displayCost(current, currency)}</td><td>{delta == null ? "Unavailable" : displayCost(delta, currency)}</td><td>{percent == null ? "Unavailable" : `${percent >= 0 ? "+" : ""}${percent.toFixed(1)}%`}</td></tr>; })}</tbody></table></div><p className="report-description">The comparison uses the immediately preceding period with the same number of calendar days. Billing values are actuals and may be revised by Azure.</p></div>}
                <div className="inventory-panel"><h3>Highest returned resource charges</h3>{costReport.top_resources.length ? <div className="inventory-table-wrap"><table className="inventory-table"><thead><tr><th>Resource</th><th>Service</th><th>Usage date</th><th>Actual cost</th></tr></thead><tbody>{costReport.top_resources.map((row, index) => <tr key={`${row.resource_id}-${index}`}><td className="mono-cell">{row.resource_id || "Resource unavailable"}</td><td>{row.service || "Unavailable"}</td><td>{row.usage_date || "Unavailable"}</td><td>{typeof row.cost === "number" && row.currency ? displayCost(row.cost, row.currency) : "Unavailable"}</td></tr>)}</tbody></table></div> : <p className="report-description">No resource charges were returned for this interval.</p>}</div>
                <div className="inventory-panel"><h3>Cost review opportunities</h3><p className="report-description">Start with the highest actual charges above. Compare VM usage over a representative period, verify workload owners and schedules, and review Azure Advisor, budgets, reservations, and Savings Plans before proposing a change. This page does not estimate savings or change Azure resources.</p><p className="report-description">{costReport.currency_handling}</p></div>
              </>}
            </div>
          </>
        )}

        {activeSection === "storage" && (
          <>
            <div className="inventory-panel"><div className="section-page-heading"><div><h3>Storage account configuration review</h3><p>Checks ARM configuration for public access, network restrictions, TLS, HTTPS, soft delete, and encryption key source.</p></div><button className="primary-action" onClick={() => void loadStorageAssessment()} disabled={storageLoading || !selectedSubscriptionId}>{storageLoading ? "Reviewing..." : "Refresh storage"}</button></div>
              {storageError && <div className="error-message">{storageError}</div>}
              {storageAssessment && <><p className="report-description">Source: {storageAssessment.data_source} Â· Accounts assessed: {storageAssessment.account_count} Â· Omitted due to per-request cap: {storageAssessment.omitted_count} Â· Read-only. Storage keys and data contents are never read.</p>
                {storageAssessment.failed_count > 0 && <div className="section-notice">{storageAssessment.failed_count} account(s) could not be read. Review the permission or API error details below; unavailable configuration is not treated as secure.</div>}
                {storageAssessment.accounts.length === 0 && storageAssessment.failed_count === 0 && <p className="report-description">No storage accounts were returned in this subscription.</p>}
                {storageAssessment.accounts.map(account => <article className="inventory-panel" key={account.resource_id}><h3>{account.name} Â· {account.sku || "SKU unavailable"}</h3><div className="inventory-table-wrap"><table className="inventory-table"><tbody><tr><th>Resource group / region</th><td>{account.resource_group || "Unavailable"} / {account.location || "Unavailable"}</td><th>Access tier</th><td>{account.access_tier || "Unavailable"}</td></tr><tr><th>Public network</th><td>{account.public_network_access || "Unavailable"} Â· firewall default: {account.network_default_action || "Unavailable"}</td><th>Public blob access</th><td>{account.public_blob_access_allowed == null ? "Unavailable" : account.public_blob_access_allowed ? "Allowed" : "Disabled"}</td></tr><tr><th>HTTPS / minimum TLS</th><td>{account.secure_transfer_required == null ? "Unavailable" : account.secure_transfer_required ? "Required" : "Not required"} / {account.minimum_tls_version || "Unavailable"}</td><th>Private endpoints / rules</th><td>{account.private_endpoint_count} / {account.network_rule_count}</td></tr><tr><th>Blob soft delete / versioning</th><td>{account.blob_soft_delete_enabled == null ? "Unavailable" : account.blob_soft_delete_enabled ? "Enabled" : "Disabled"} / {account.blob_versioning_enabled == null ? "Unavailable" : account.blob_versioning_enabled ? "Enabled" : "Disabled"}</td><th>Encryption key source</th><td>{account.encryption_key_source || "Unavailable"}</td></tr></tbody></table></div>{account.findings.length ? <div className="security-finding-list">{account.findings.map((finding, index) => <article className="security-finding" key={`${finding.title}-${index}`}><div className="security-finding-heading"><strong>{finding.title}</strong><span className={`severity-pill severity-${finding.severity.toLowerCase()}`}>{finding.severity}</span></div><p>Recommendation: {finding.recommendation}</p></article>)}</div> : <p className="report-description">No findings were identified from the configuration fields returned. Missing fields remain unavailable; this is not a full storage security certification.</p>}</article>)}
                {storageAssessment.failures.map(failure => <div className="error-message" key={failure.resource_id}>{failure.resource_id}: {failure.error}</div>)}
                {storageAssessment.limitations.map(note => <p className="report-description" key={note}>{note}</p>)}
              </>}
            </div>
          </>
        )}

        {activeSection === "logs" && (
          <>
            <div className="inventory-panel"><div className="section-page-heading"><div><h3>Azure Activity Log search</h3><p>Search control-plane operations in the selected subscription. This does not query guest OS or application logs.</p></div><button className="primary-action" onClick={() => void loadActivityLogs()} disabled={activityLogLoading || !selectedSubscriptionId}>{activityLogLoading ? "Searching..." : "Search logs"}</button></div>
              <div className="section-actions"><label className="subscription-selector">Lookback period<select value={activityLogHours} onChange={event => setActivityLogHours(Number(event.target.value))}>{[1, 6, 24, 72, 168].map(hours => <option key={hours} value={hours}>{hours} hours</option>)}</select></label><label className="subscription-selector">Search operation, resource, status or correlation ID<input value={activityLogSearch} onChange={event => setActivityLogSearch(event.target.value)} maxLength={200} placeholder="e.g. restart, VM name, failed" /></label></div>
              {activityLogError && <div className="error-message">{activityLogError}</div>}
              {activityLogs && <><p className="report-description">Source: {activityLogs.data_source} Â· Window: last {activityLogs.period_hours} hours Â· Collected (UTC): {activityLogs.collected_at_utc} Â· Events returned: {activityLogs.total_events}</p>{activityLogs.events.length ? <div className="inventory-table-wrap"><table className="inventory-table"><thead><tr><th>Timestamp (UTC)</th><th>Operation</th><th>Status</th><th>Level</th><th>Resource group</th><th>Resource</th><th>Correlation ID</th><th>Description</th></tr></thead><tbody>{activityLogs.events.map((event, index) => <tr key={`${event.correlation_id}-${index}`}><td>{event.timestamp ? new Date(event.timestamp).toISOString() : "Unavailable"}</td><td>{event.operation || "Unavailable"}</td><td>{event.status || "Unavailable"}</td><td>{event.level || "Unavailable"}</td><td>{event.resource_group || "Unavailable"}</td><td className="mono-cell">{event.resource_id || "Unavailable"}</td><td className="mono-cell">{event.correlation_id || "Unavailable"}</td><td>{event.description || ""}</td></tr>)}</tbody></table></div> : <p className="report-description">No matching Activity Log events were returned. Check the search terms, retention period, and Monitoring Reader access.</p>}</>}
            </div>
          </>
        )}

        {activeSection === "security" && (
          <>
            <div className="security-module-shell">
              <div className="section-actions security-toolbar">
                <label className="subscription-selector">Defender scope<select value={securitySubscriptionScope} onChange={event => setSecuritySubscriptionScope(event.target.value)}><option value="selected">Selected subscription ({selectedSubscriptionId})</option><option value="all">All accessible subscriptions</option></select></label>
                <button className="secondary-button" onClick={() => void loadSecurityFindings()} disabled={securityLoading || !selectedSubscriptionId}>{securityLoading ? "Collecting Defender data..." : "Refresh security data"}</button>
              </div>
              <nav className="security-subnav" aria-label="Microsoft Defender for Cloud modules">{SECURITY_VIEWS.map(view => <button key={view} className={`iam-tab ${securityView === view ? "active" : ""}`} onClick={() => { setSecurityView(view); setSecuritySearch(""); setSecuritySeverity("All"); }}>{view}</button>)}</nav>
              {securityError && <div className="error-message">{securityError}</div>}
              {securityLoading && !securityIntel && <div className="section-notice">Reading Defender for Cloud posture, assessments, alerts, compliance and supported attack-path data. This is read-only and can take a short while across multiple subscriptions.</div>}
              {securityIntel && <>
                {securityView === "Security Overview" && <>
                  <div className="inventory-cards">
                    <button className="inventory-card security-kpi" onClick={() => setSecurityView("Defender Coverage")}><span>Subscriptions in scope</span><strong>{securityIntel.subscription_count ?? 0}</strong></button>
                    <button className="inventory-card security-kpi" onClick={() => setSecurityView("Security Inventory")}><span>Inventory resources (ARG)</span><strong>{(securityIntel.sources?.resource_inventory ?? []).length}</strong></button><button className="inventory-card security-kpi" onClick={() => setSecurityView("Security Recommendations")}><span>Assessment records</span><strong>{(securityIntel.sources?.assessments ?? []).length}</strong></button>
                    <button className="inventory-card security-kpi" onClick={() => { setSecurityView("Security Risk Assessment"); setSecuritySeverity("Critical"); }}><span>Unhealthy assessments</span><strong>{(securityIntel.sources?.assessments ?? []).filter((row: any) => String(row.status).toLowerCase() === "unhealthy").length}</strong></button>
                    <button className="inventory-card security-kpi" onClick={() => setSecurityView("Secure Score")}><span>Secure score records</span><strong>{(securityIntel.sources?.secure_scores ?? []).length}</strong></button>
                    <button className="inventory-card security-kpi" onClick={() => setSecurityView("Security Alerts")}><span>Alert records</span><strong>{(securityIntel.sources?.alerts ?? []).length}</strong></button>
                    <button className="inventory-card security-kpi" onClick={() => setSecurityView("Attack Path Analysis")}><span>Attack paths</span><strong>{(securityIntel.sources?.attack_paths ?? []).length}</strong></button>
                    <button className="inventory-card security-kpi" onClick={() => setSecurityView("Regulatory Compliance")}><span>Compliance standards</span><strong>{(securityIntel.sources?.compliance_standards ?? []).length}</strong></button>
                  </div>
                  <div className="inventory-panel"><h3>Secure score by subscription</h3><p className="report-description">Source values are shown per subscription; this dashboard does not average or invent a cross-subscription score.</p>{(securityIntel.sources?.secure_scores ?? []).length ? <div className="inventory-table-wrap"><table className="inventory-table"><thead><tr><th>Subscription</th><th>Initiative</th><th>Current</th><th>Maximum</th><th>Source percentage</th><th>Weight</th></tr></thead><tbody>{securityIntel.sources.secure_scores.map((score: any, index: number) => <tr key={`${score.subscription_id}-${score.name}-${index}`}><td>{score.subscription_name ?? score.subscription_id}</td><td>{score.display_name ?? score.name}</td><td>{score.current ?? "Unavailable"}</td><td>{score.maximum ?? "Unavailable"}</td><td>{score.percentage == null ? "Unavailable" : `${(Number(score.percentage) * 100).toFixed(1)}%`}</td><td>{score.weight ?? "Unavailable"}</td></tr>)}</tbody></table></div> : <p className="report-description">Secure Score was not returned. Check Defender plan availability, Security Reader access, and the source status below.</p>}</div>
                  <div className="inventory-panel"><h3>Data source coverage</h3><div className="inventory-table-wrap"><table className="inventory-table"><thead><tr><th>Source</th><th>Available subscriptions</th><th>Unavailable subscriptions</th><th>Records</th></tr></thead><tbody>{Object.entries(securityIntel.source_status ?? {}).map(([name, status]: [string, any]) => <tr key={name}><td>{name.replaceAll("_", " ")}</td><td>{status.available_subscriptions}</td><td>{status.unavailable_subscriptions}</td><td>{status.record_count}</td></tr>)}</tbody></table></div></div>
                </>}
                {securityView !== "Security Overview" && <div className="inventory-panel">
                  <div className="section-page-heading"><div><h3>{securityView}</h3><p>Live Defender for Cloud evidence Â· collected {securityIntel.collected_at_utc} Â· read-only</p></div>{securityView === "Security Reports" && <div className="iam-export-actions"><button className="secondary-button" onClick={() => void exportSecurityReport("csv")}>All CSVs (.zip)</button><button className="secondary-button" onClick={() => void exportSecurityReport("xlsx")}>Complete Excel</button><button className="secondary-button" onClick={() => void exportSecurityReport("pdf")}>Complete PDF</button><button className="primary-button" onClick={() => void exportSecurityReport("all")}>Download all formats</button></div>}</div>
                  {securityView === "Security Reports" && <p className="report-description">Each download performs a fresh, read-only Azure collection and exports every returned source record, including source status, collection failures and limitations. â€œDownload all formatsâ€ contains Excel, per-dataset CSVs, PDF and a snapshot manifest generated from the same collection.</p>}
                  <div className="iam-table-toolbar"><label className="subscription-selector">Search evidence<input value={securitySearch} onChange={event => setSecuritySearch(event.target.value)} placeholder="Name, resource, category or status" /></label><label className="subscription-selector">Severity<select value={securitySeverity} onChange={event => setSecuritySeverity(event.target.value)}>{["All", "Critical", "High", "Medium", "Low", "Informational", "Unknown / Unclassified"].map(value => <option key={value}>{value}</option>)}</select></label><label className="subscription-selector">Subscription<select value={securitySubscriptionFilter} onChange={event => setSecuritySubscriptionFilter(event.target.value)}><option>All</option>{[...new Map(Object.values(securityIntel.sources ?? {}).flat().filter((row: any) => row.subscription_id).map((row: any) => [row.subscription_id, row.subscription_name ?? row.subscription_id])).entries()].map(([id, name]) => <option key={String(id)} value={String(id)}>{String(name)}</option>)}</select></label><label className="subscription-selector">Resource group<select value={securityResourceGroupFilter} onChange={event => setSecurityResourceGroupFilter(event.target.value)}><option>All</option>{[...new Set((securityIntel.sources?.resource_inventory ?? []).map((row: any) => row.resourceGroup).filter(Boolean))].map(value => <option key={String(value)}>{String(value)}</option>)}</select></label><label className="subscription-selector">Resource type<select value={securityResourceTypeFilter} onChange={event => setSecurityResourceTypeFilter(event.target.value)}><option>All</option>{[...new Set((securityIntel.sources?.resource_inventory ?? []).map((row: any) => row.type).filter(Boolean))].map(value => <option key={String(value)}>{String(value)}</option>)}</select></label><label className="subscription-selector">Status<select value={securityStatusFilter} onChange={event => setSecurityStatusFilter(event.target.value)}><option>All</option>{[...new Set(Object.values(securityIntel.sources ?? {}).flat().map((row: any) => row.status ?? row.state).filter(Boolean))].map(value => <option key={String(value)}>{String(value)}</option>)}</select></label></div>
                  {securityView === "Security Incidents" && securityIntel.source_status?.incidents?.status === "unavailable" && <div className="section-notice report-limit">Microsoft Graph incident source is unavailable. Check the failure below. For HTTP 403, this view needs Microsoft Graph delegated <code>SecurityIncident.Read.All</code> consent and a supported Security Reader, Global Reader, Security Operator, or Security Administrator role. Defender alerts remain separate from incidents.</div>}
                  {securityView === "Security Incidents" && securityIntel.source_status?.incidents?.status === "available" && securityRowsForView().length === 0 && <div className="section-notice">Microsoft Graph Security incidents were queried successfully, but no incident records were returned in the signed-in identity's visible retention scope. This does not establish that no security risk exists.</div>}
                  {securityView === "Security Incidents" && securityRowsForView().length > 0 && <div className="section-notice">Showing {securityRowsForView().length} actual tenant-visible Microsoft Graph Security incident records. Select <strong>View incident</strong> to see severity, status, related alerts, affected service/resource context and source timestamps. Incidents are distinct from Defender for Cloud alerts.</div>}
                  {securityView === "Cloud Security Explorer" && <div className="section-notice">The interactive Cloud Security Explorer query UI is not exposed by this collector. This app retrieves documented attack-path records through Azure Resource Graph; use the Azure portal Cloud Security Explorer for custom graph queries.</div>}
                  {securityView === "Environment Settings" && <div className="section-notice">Defender plan and environment settings are not currently collected. No plan state is inferred from missing assessments. Use Defender for Cloud Environment settings to verify plans and coverage.</div>}
                  {["Sensitive Data Discovery", "Data Threat Detection", "Data and AI Security", "DevOps Security"].includes(securityView) && <div className="section-notice">This view only shows matching assessment records returned by the enabled Defender APIs. Dedicated data classification, threat detection, or DevOps results are not available from the current integration unless the source assessments include those categories.</div>}
                  {["Workload Protections", "Network Security", "Vulnerability Assessment"].includes(securityView) && <div className="section-notice">This view is filtered from actual Defender assessments by the source category and title. Defender does not always label recommendations with these portal categories, so an empty list is not proof of no risk.</div>}
                  {securityView === "Security Investigation History" && <p className="report-description">Local history stores collection timestamp, scope and source counts only; it does not keep alert details or sensitive investigation content.</p>}
                  {securityView === "Remediation Management" && <div className="section-notice">Recommendations are guidance only. This module never changes Azure resources or marks findings resolved; review the source recommendation and approve any change through your normal process.</div>}
                  {securityView === "Security Risk Assessment" && <div className="section-notice">Severity below is preserved from Microsoft source metadata. Business risk and remediation priority are not calculated because impact context is not available.</div>}
                  {securityRowsForView().length ? <div className="inventory-table-wrap"><table className="inventory-table security-evidence-table"><thead><tr>{securityColumnsForView().map(key => <th key={key}>{key === "source_severity" ? "Source severity" : key === "normalized_severity" ? "Normalized severity" : key.replaceAll("_", " ")}</th>)}<th>Details</th></tr></thead><tbody>{securityRowsForView().slice(0, 500).map((row, index) => { const columns = securityColumnsForView(); const isIncident = securityView === "Security Incidents"; return <tr key={String(row.id ?? row.resource_id ?? row.name ?? index)}>{columns.map(key => <td key={key}>{key.includes("severity") ? <span className={`severity-pill ${securitySeverityClass(row[key])}`}>{row[key] == null || row[key] === "" ? "Not provided by source" : String(row[key])}</span> : typeof row[key] === "object" && row[key] !== null ? JSON.stringify(row[key]) : String(row[key] ?? "Not provided by source")}</td>)}<td className="security-row-actions"><button className="secondary-button" onClick={() => showSecurityRecord(row)}>{isIncident ? "View incident" : securityView === "Security Alerts" ? "View alert" : "View details"}</button><button className="secondary-button" onClick={() => investigateSecurityRecord(row)}>Investigate</button></td></tr>; })}</tbody></table></div> : !["Security Incidents", "Cloud Security Explorer", "Environment Settings", "Sensitive Data Discovery", "Data Threat Detection", "Data and AI Security", "DevOps Security", "Workload Protections", "Network Security", "Vulnerability Assessment"].includes(securityView) && <p className="report-description">No records were returned for this view. Check the source status, subscription scope, Defender plan, and permissions; an empty result does not prove the environment is secure.</p>}
                  {securityRowsForView().length > 500 && <p className="report-description">Showing the first 500 records. Exports include all records matching the current filters.</p>}
                  {(securityIntel.failures ?? []).map((failure: any, index: number) => <p className="report-description" key={index}>{failure.subscription_name ?? failure.subscription_id} ? {failure.source}: {failure.message}{failure.http_status ? ` (HTTP ${failure.http_status})` : ""}</p>)}
                </div>}
                <div className="section-notice">Sources: Microsoft.Security assessments, secure scores, secure score controls, alerts, regulatory compliance standards, and Azure Resource Graph inventory and attack paths. Raw source severity is preserved; unknown severity remains unclassified. Collection status and limitations are shown above.</div>
                {(securityIntel.limitations ?? []).map((note: string, index: number) => <p className="report-description" key={index}>{note}</p>)}
                {(securityIntel.failures ?? []).map((failure: any, index: number) => <div className="section-notice report-limit" key={index}>{failure.subscription_name ?? failure.subscription_id} ? {failure.source}: {failure.message}{failure.http_status ? ` (HTTP ${failure.http_status})` : ""}</div>)}
              </>}
            </div>
            {securitySelectedRecord && <div className="security-detail-backdrop" role="presentation" onMouseDown={() => setSecuritySelectedRecord(null)}><section className="security-detail-dialog" role="dialog" aria-modal="true" aria-labelledby="security-detail-title" onMouseDown={event => event.stopPropagation()}>
              <header className="security-detail-header"><div><span className="security-detail-eyebrow">LIVE AZURE / MICROSOFT SECURITY EVIDENCE</span><h2 id="security-detail-title">{securitySelectedRecord.name ?? securitySelectedRecord.title ?? securitySelectedRecord.display_name ?? "Security record"}</h2><p>{securitySelectedRecord.id ?? securitySelectedRecord.incident_id ?? securitySelectedRecord.alert_id ?? "Source did not provide a record ID"}</p></div><button className="secondary-button" onClick={() => setSecuritySelectedRecord(null)} aria-label="Close details">Close</button></header>
              <div className="security-detail-severity"><div><small>Source severity</small><strong>{securitySelectedRecord.source_severity || "Not provided by source"}</strong></div><div><small>Normalized severity</small><strong>{securitySelectedRecord.normalized_severity || "Not classified"}</strong></div><div><small>Status</small><strong>{securitySelectedRecord.status ?? securitySelectedRecord.state ?? "Not provided by source"}</strong></div></div>
              <div className="security-detail-grid">{[["Record type", securityView === "Security Incidents" ? "Microsoft Graph security incident" : securityView === "Security Alerts" ? "Defender alert" : "Defender for Cloud record"], ["Subscription", securitySelectedRecord.subscription_name ?? securitySelectedRecord.subscription_id], ["Subscription ID", securitySelectedRecord.subscription_id], ["Resource group", securitySelectedRecord.resource_group], ["Resource / VM", securitySelectedRecord.resource_name ?? securitySelectedRecord.resourceName], ["Service", securitySelectedRecord.service_name], ["Resource type", securitySelectedRecord.resource_type], ["Location", securitySelectedRecord.location], ["Source", securitySelectedRecord.source ?? securitySelectedRecord.source_name ?? securitySelectedRecord.provider], ["Category", securitySelectedRecord.category], ["Created", securitySelectedRecord.created_at ?? securitySelectedRecord.created_date_time ?? securitySelectedRecord.time_created], ["Updated", securitySelectedRecord.last_updated_at ?? securitySelectedRecord.last_update_date_time], ["Tenant", securitySelectedRecord.tenant_id], ["Classification", securitySelectedRecord.classification], ["Determination", securitySelectedRecord.determination]].map(([label, value]) => <div className="security-detail-card" key={label}><small>{label}</small><strong>{value == null || value === "" ? "Not supplied by source" : String(value)}</strong></div>)}</div>
              {securitySelectedRecord.description && <section className="security-detail-section"><h3>Description</h3><p>{securitySelectedRecord.description}</p></section>}{securitySelectedRecord.summary && <section className="security-detail-section"><h3>Summary</h3><p>{securitySelectedRecord.summary}</p></section>}{securitySelectedRecord.remediation && <section className="security-detail-section"><h3>Recommendation from source</h3><p>{securitySelectedRecord.remediation}</p></section>}
              {Array.isArray(securitySelectedRecord.affected_resources) && <section className="security-detail-section"><h3>Affected resources ({securitySelectedRecord.affected_resources.length})</h3>{securitySelectedRecord.affected_resources.length ? <div className="inventory-table-wrap"><table className="inventory-table"><thead><tr><th>Resource</th><th>Resource group</th><th>Subscription</th><th>Service / type</th><th>Resource ID</th></tr></thead><tbody>{securitySelectedRecord.affected_resources.map((resource: any, index: number) => <tr key={`${resource.id ?? resource.name}-${index}`}><td>{resource.name ?? "Not supplied"}</td><td>{resource.resource_group ?? "Not supplied"}</td><td>{resource.subscription_id ?? "Not supplied"}</td><td>{resource.service_name ?? resource.resource_type ?? "Not supplied"}</td><td>{resource.id ?? "Not supplied"}</td></tr>)}</tbody></table></div> : <p>Azure did not identify affected resources in this record.</p>}</section>}
              {Array.isArray(securitySelectedRecord.alerts) && <section className="security-detail-section"><h3>Related alerts ({securitySelectedRecord.alerts.length})</h3>{securitySelectedRecord.alerts.length ? <div className="inventory-table-wrap"><table className="inventory-table"><thead><tr><th>Alert</th><th>Source severity</th><th>Status</th><th>Category</th><th>Created</th><th>Detection</th></tr></thead><tbody>{securitySelectedRecord.alerts.map((alert: any, index: number) => <tr key={`${alert.id ?? alert.alert_id}-${index}`}><td>{alert.title ?? alert.name ?? alert.id ?? alert.alert_id ?? "Alert"}</td><td>{alert.source_severity ?? "Not provided"}</td><td>{alert.status ?? "Not provided"}</td><td>{alert.category ?? "Not provided"}</td><td>{alert.created_date_time ?? alert.created_at ?? "Not provided"}</td><td>{alert.detection_source ?? alert.service_source ?? "Not provided"}</td></tr>)}</tbody></table></div> : <p>No related alerts were expanded by the source API.</p>}</section>}
              <details className="security-source-json"><summary>All returned source fields</summary><pre>{JSON.stringify(securitySelectedRecord, null, 2)}</pre></details>
              <footer className="security-detail-footer"><span>Collection time: {securityIntel?.collected_at_utc ?? "Not available"}. Missing values mean the source did not return that field.</span><div className="security-detail-footer-actions">{typeof securitySelectedRecord.incident_url === "string" && securitySelectedRecord.incident_url.startsWith("https://security.microsoft.com/") && <a className="secondary-button" href={securitySelectedRecord.incident_url} target="_blank" rel="noreferrer">Open in Microsoft Security</a>}<button className="primary-action" onClick={() => investigateSecurityRecord(securitySelectedRecord)}>Investigate with TechOps AI</button></div></footer>
            </section></div>}
            {securityView === "Security Overview" && <div className="inventory-panel"><h3>General security review checklist</h3><p className="report-description">These are guidance checks, not detected tenant findings.</p><div className="security-finding-list">{COMMON_SECURITY_CHECKS.map(check => <article className="security-finding" key={check.title}><div className="security-finding-heading"><strong>{check.title}</strong><span className={`severity-pill ${securitySeverityClass(check.severity)}`}>{check.severity} guidance</span></div><p>{check.details}</p><p><strong>Recommendation:</strong> {check.recommendation}</p><button className="secondary-button" onClick={() => openAssistant(`Help me review this Azure security weak area: ${check.title}. Details: ${check.details} Recommend safe verification steps and a low-risk remediation plan.`)}>Ask about this check</button></article>)}</div></div>}
          </>
        )}
        {activeSection === "backup" && (
          <div className="inventory-panel"><div className="section-page-heading"><div><h3>Azure backup protection & recovery points</h3><p>Read-only list of protected items in Recovery Services vaults.</p></div><button className="secondary-button" onClick={() => void loadBackupInventory()} disabled={backupLoading}>{backupLoading ? "Loading..." : "â†» Refresh"}</button></div>
            {backupLoading && !backupInventory && <p className="report-description">Loading protected items...</p>}{backupError && <div className="error-message">{backupError}</div>}
            {backupInventory && <><div className="inventory-cards"><div className="inventory-card"><span>Recovery Services vaults</span><strong>{backupInventory.vault_count}</strong></div><div className="inventory-card"><span>Protected items</span><strong>{backupInventory.protected_items.length}</strong></div><div className="inventory-card"><span>Unhealthy / failed</span><strong>{backupInventory.protected_items.filter(item => /fail|error|unhealthy/i.test(`${item.health} ${item.last_backup_status} ${item.protection_state}`)).length}</strong></div></div>{backupInventory.partial && <div className="section-notice">Some vaults could not be read: {backupInventory.failed_vaults?.join(", ") || "check access"}. Results are partial.</div>}{backupInventory.protected_items.length === 0 ? <p className="report-description">No protected items were returned. Verify Recovery Services vaults exist and the identity has backup read permissions.</p> : <div className="inventory-table-wrap"><table className="inventory-table"><thead><tr><th>Workload</th><th>Vault</th><th>Health</th><th>Protection</th><th>Last backup</th><th>Last recovery point</th></tr></thead><tbody>{backupInventory.protected_items.map((item, index) => <tr key={`${item.vault}-${item.name}-${index}`}><td>{item.name}<br/><small>{item.workload_type || "Workload unknown"}</small></td><td>{item.vault}</td><td>{item.health || "Unknown"}</td><td>{item.protection_state || "Unknown"}</td><td>{item.last_backup_status || "Unknown"}{item.last_backup_time ? <><br/><small>{new Date(item.last_backup_time).toLocaleString()}</small></> : null}</td><td>{item.last_recovery_point ? new Date(item.last_recovery_point).toLocaleString() : "Not reported"}</td></tr>)}</tbody></table></div>}<div className="section-notice">Restore is intentionally not started from this page. To avoid overwriting production data, use Azureâ€™s Restore workflow, restore to an isolated/new target first, validate application data, then plan a controlled cutover.</div><button className="primary-action" onClick={() => openAssistant("Help me troubleshoot an Azure backup or restore issue. Explain how to verify backup job status, confirm recovery-point integrity, and test restoring to an isolated target. Distinguish advice from live checks.")}>Ask TechOps AI about backup or restore</button></>}
            {inventory && <div className="inventory-panel"><h3>App Service and Function App backup history</h3><p className="report-description">Lists backup metadata without retrieving storage URLs, SAS tokens, or connection strings.</p><div className="section-actions"><label className="subscription-selector">App or Function App<select value={appBackupResourceId} onChange={event => { setAppBackupResourceId(event.target.value); setAppBackupRows(null); }}><option value="">Select an app</option>{[...(inventory.app_services ?? []), ...(inventory.function_apps ?? [])].map(app => <option key={app.resource_id} value={app.resource_id}>{app.service_type}: {app.name}</option>)}</select></label><button className="primary-action" onClick={() => void loadAppBackupHistory()} disabled={!appBackupResourceId || appBackupLoading}>{appBackupLoading ? "Loading..." : "Load backup history"}</button></div>{appBackupError && <div className="error-message">{appBackupError}</div>}{appBackupRows && (appBackupRows.length ? <div className="inventory-table-wrap"><table className="inventory-table"><thead><tr><th>Backup</th><th>Status</th><th>Created</th><th>Finished</th><th>Size</th><th>Last restore</th></tr></thead><tbody>{appBackupRows.map((backup, index) => <tr key={`${backup.name}-${index}`}><td>{backup.name}</td><td>{backup.status}</td><td>{backup.created ? new Date(backup.created).toLocaleString() : "â€”"}</td><td>{backup.finished ? new Date(backup.finished).toLocaleString() : "â€”"}</td><td>{backup.size_bytes == null ? "â€”" : `${(backup.size_bytes / 1024 / 1024).toFixed(1)} MB`}</td><td>{backup.last_restore ? new Date(backup.last_restore).toLocaleString() : "Never / unavailable"}</td></tr>)}</tbody></table></div> : <p className="report-description">No app backup history was returned for this resource. Confirm backups are configured and supported by its hosting plan.</p>)}</div>}
          </div>
        )}

        {activeSection === "iam" && renderIamSection()}

        {activeSection === "knowledge" && (
          <div className="empty-knowledge">
            <div className="empty-knowledge-icon">â–¤</div>
            <h3>No knowledge sources are indexed yet</h3>
            <p>This section is open and working, but the project does not currently contain an indexed document collection. You can still ask TechOps AI a question or attach a screenshot.</p>
            <button className="primary-action" onClick={() => openAssistant("Answer using available technical guidance. If you need a specific document or environment detail, tell me what is missing.")}>Ask TechOps AI</button>
          </div>
        )}

        {activeSection === "reports" && (
          <>
            <div className="inventory-panel central-report-builder">
              <div className="section-page-heading"><div><h3>Enterprise Reports & Analytics</h3><p>Collect read-only evidence from the selected Azure subscription and export reports with source, collection time, period, and coverage notes.</p></div></div>
              <div className="section-actions report-filters">
                <label className="subscription-selector">Report module<select value={reportModule} onChange={event => { setReportModule(event.target.value as (typeof REPORT_MODULES)[number]); setGeneratedReport(null); setReportError(""); }}>{REPORT_MODULES.map(module => <option key={module}>{module}</option>)}</select></label><label className="subscription-selector">Subscription<select value={selectedSubscriptionId} onChange={event => { setSelectedSubscriptionId(event.target.value); void loadAzureInventory(event.target.value); }}><option value="">Select a subscription</option>{(inventory?.subscriptions ?? []).map(subscription => <option key={subscription.subscription_id} value={subscription.subscription_id}>{subscription.name} Â· {subscription.state}</option>)}</select></label>
                <label className="subscription-selector">From<input type="date" value={costFrom} max={costTo} onChange={event => setCostFrom(event.target.value)} /></label>
                <label className="subscription-selector">To<input type="date" value={costTo} min={costFrom} max={new Date().toISOString().slice(0, 10)} onChange={event => setCostTo(event.target.value)} /></label>
                <button className="primary-action" onClick={() => void generateCentralReport()} disabled={reportLoading || !selectedSubscriptionId}>{reportLoading ? "Collecting evidence..." : "Generate report"}</button>
                {reportModule === "VM Incident RCA" && <label className="subscription-selector">Virtual machine<select value={rcaVmId} onChange={event => setRcaVmId(event.target.value)}><option value="">Select a VM</option>{(inventory?.virtual_machines ?? []).filter(vm => vm.resource_id).map(vm => <option key={vm.resource_id} value={vm.resource_id}>{vm.name} ? {vm.resource_group}</option>)}</select></label>}
                {reportModule === "App Service Backup History" && <label className="subscription-selector">App or Function App<select value={appBackupResourceId} onChange={event => setAppBackupResourceId(event.target.value)}><option value="">Select an app</option>{[...(inventory?.app_services ?? []), ...(inventory?.function_apps ?? [])].map(app => <option key={app.resource_id} value={app.resource_id}>{app.service_type}: {app.name}</option>)}</select></label>}
              </div>
              <p className="report-description">Choose a subscription and report module. Cost uses the selected dates; logs uses the range as a trailing lookback (up to 7 days); inventory, storage, security, backup, and IAM reports are point-in-time snapshots. Sources and coverage gaps are included.</p>
              {reportError && <div className="error-message">{reportError}</div>}
              {generatedReport && <div className="section-actions report-filters">
                <label className="subscription-selector">Search report rows<input value={reportSearch} onChange={event => setReportSearch(event.target.value)} placeholder="Search evidence" /></label>
                <label className="subscription-selector">Resource group<select value={reportResourceGroup} onChange={event => setReportResourceGroup(event.target.value)}><option value="">All resource groups</option>{Array.from(new Set(generatedReport.rows.map(row => String(row.resource_group ?? row.resourceGroup ?? "")).filter(Boolean))).map(value => <option key={value}>{value}</option>)}</select></label>
                <label className="subscription-selector">Resource type<select value={reportResourceType} onChange={event => setReportResourceType(event.target.value)}><option value="">All resource types</option>{Array.from(new Set(generatedReport.rows.map(row => String(row.record_type ?? row.resource_type ?? row.type ?? "")).filter(Boolean))).map(value => <option key={value}>{value}</option>)}</select></label>
                <label className="subscription-selector">Region<select value={reportRegion} onChange={event => setReportRegion(event.target.value)}><option value="">All regions</option>{Array.from(new Set(generatedReport.rows.map(row => String(row.location ?? row.region ?? "")).filter(Boolean))).map(value => <option key={value}>{value}</option>)}</select></label>
              </div>}
              {generatedReport && <div className="central-report-result">
                <div className="section-page-heading"><div><h3>{generatedReport.title}</h3><p>{String(generatedReport.metadata.record_count)} records Â· {String(generatedReport.metadata.data_source)} Â· Collected {generatedReport.collectedAt}</p></div><div className="iam-export-actions"><button className="secondary-button" onClick={exportCentralReportCsv} disabled={!filteredCentralReportRows().length}>CSV</button><button className="secondary-button" onClick={() => void exportCentralReportXlsx()} disabled={!filteredCentralReportRows().length}>Excel (.xlsx)</button><button className="secondary-button" onClick={exportCentralReportPdf} disabled={!filteredCentralReportRows().length}>PDF / Print</button></div></div>
                <p className="report-description">Scope: subscription {String(generatedReport.metadata.subscription_id)} Â· Period {String(generatedReport.metadata.reporting_period_from ? `${generatedReport.metadata.reporting_period_from} through ${generatedReport.metadata.reporting_period_to}` : generatedReport.metadata.reporting_period)} Â· Read-only evidence.</p>
                {generatedReport.limitations.map((note, index) => <div className="section-notice report-limit" key={index}>{note}</div>)}
                {filteredCentralReportRows().length > 0 ? <><div className="inventory-table-wrap"><table className="inventory-table"><thead><tr>{Array.from(new Set(filteredCentralReportRows().slice(0, 100).flatMap(row => Object.keys(row)))).map(key => <th key={key}>{key.replaceAll("_", " ")}</th>)}</tr></thead><tbody>{filteredCentralReportRows().slice(0, 100).map((row, index) => { const columns = Array.from(new Set(filteredCentralReportRows().slice(0, 100).flatMap(item => Object.keys(item)))); return <tr key={String(row.id ?? row.resource_id ?? row.name ?? index)}>{columns.map(key => <td key={key}>{typeof row[key] === "object" && row[key] !== null ? JSON.stringify(row[key]) : String(row[key] ?? "â€”")}</td>)}</tr>; })}</tbody></table></div>{filteredCentralReportRows().length > 100 && <p className="report-description">Showing the first 100 rows; all {filteredCentralReportRows().length} filtered rows are included in exports.</p>}</> : <p className="report-description">No records match this scope, period, and filter selection.</p>}
              </div>}
            </div>
            {inventory && <>
              <div className="report-intro"><div><h3>Azure inventory snapshot</h3><p>Current read-only inventory for the selected subscription.</p></div><button className="primary-action" onClick={downloadInventoryReport}>Download inventory CSV</button></div>
              <div className="inventory-cards"><div className="inventory-card"><span>Resource groups</span><strong>{inventory.resource_groups.length}</strong></div><div className="inventory-card"><span>Virtual machines</span><strong>{inventory.virtual_machines.length}</strong></div><div className="inventory-card"><span>Network interfaces</span><strong>{inventory.network_interfaces.length}</strong></div><div className="inventory-card"><span>Security groups</span><strong>{inventory.network_security_groups.length}</strong></div></div>
              <div className="inventory-panel"><h3>VM incident triage (read-only)</h3><p className="report-description">Correlates Azure Monitor CPU samples with Activity Log events for the selected VM. Requires Azure Monitor Reader and Activity Log Reader access.</p><div className="section-actions"><label className="subscription-selector">Virtual machine<select value={rcaVmId} onChange={event => setRcaVmId(event.target.value)}><option value="">Select a VM</option>{inventory.virtual_machines.filter(vm => vm.resource_id).map(vm => <option key={vm.resource_id} value={vm.resource_id}>{vm.name} Â· {vm.resource_group}</option>)}</select></label><label className="subscription-selector">Lookback hours<select value={rcaHours} onChange={event => setRcaHours(Number(event.target.value))}>{[1, 3, 6, 12, 24].map(hours => <option key={hours} value={hours}>{hours}</option>)}</select></label><button className="primary-action" onClick={() => void runVmRca()} disabled={!rcaVmId || rcaLoading}>{rcaLoading ? "Gathering evidence..." : "Run VM triage"}</button></div>{rcaError && <div className="error-message">{rcaError}</div>}{rcaResult && <pre className="rca-output">{JSON.stringify(rcaResult, null, 2)}</pre>}</div>
            </>}
          </>
        )}
      </div>
    );
  }

  function speakText(text: string) {
    if (!voiceEnabled || !("speechSynthesis" in window)) return;
    if (!responseLanguage) {
      setError("Enter a valid BCP 47 language locale, such as hi-IN or fr-CA.");
      return;
    }

    window.speechSynthesis.cancel();

    const utterance = new SpeechSynthesisUtterance(text);
    utterance.lang = activeLocale;
    utterance.rate = 1;
    utterance.pitch = 1;

    utterance.onstart = () => setSpeaking(true);
    utterance.onend = () => setSpeaking(false);
    utterance.onerror = () => setSpeaking(false);

    window.speechSynthesis.speak(utterance);
  }

  function stopSpeaking() {
    window.speechSynthesis?.cancel();
    setSpeaking(false);
  }

  async function sendMessage(overrideText?: string, notice?: string) {
    const attachedImages = imageAttachments.map(image => image.dataUrl);
    const text = (overrideText ?? question).trim() || (attachedImages.length
      ? "Please inspect this screenshot, identify the visible issue, and suggest a solution."
      : "");

    if ((!text && !attachedImages.length) || loading) return;
    if (!responseLanguage) {
      setError("Choose a language or enter a valid BCP 47 locale, such as hi-IN or fr-CA.");
      return;
    }

    stopSpeaking();
    setMessages(previous => [...previous, { role: "user", content: text, images: attachedImages }]);
    setQuestion("");
    setImageAttachments([]);
    setLoading(true);
    setLoadingStage("Generating answer...");
    setError("");

    let streamPlaceholderAdded = false;
    try {
      const useStreaming = provider === "ollama";
      if (attachedImages.length) setLoadingStage("Reading screenshot and troubleshooting...");
      const response = await fetch(useStreaming ? "/api/chat/stream" : "/api/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          question: text,
          provider,
          language: responseLanguage,
          images: attachedImages,
        })
      });

      if (!response.ok) {
        const data = await response.json().catch(() => ({}));
        throw new Error(
          data.detail || data.message || `Backend returned HTTP ${response.status}`
        );
      }

      if (useStreaming) {
        const finalAnswer = await consumeChatStream(
          response,
          content => {
            setLoadingStage("Writing your answer...");
            if (!streamPlaceholderAdded) {
              streamPlaceholderAdded = true;
              setMessages(previous => [...previous, { role: "assistant", content, question: text }]);
              return;
            }
            setMessages(previous => {
              const updated = [...previous];
              updated[updated.length - 1] = { role: "assistant", content, question: text };
              return updated;
            });
          },
          setLoadingStage,
        );
        speakText(finalAnswer);
        return;
      }

      const data = await response.json();

      const answer =
        data.answer ??
        data.response ??
        data.message ??
        data.result ??
        "The backend returned a response, but no answer field was found.";

      const finalAnswer = String(answer);
      const responseNotice = [notice, data.fallback_notice]
        .filter((value): value is string => typeof value === "string" && value.length > 0)
        .join(" ");

      setMessages(previous => [
        ...previous,
        { role: "assistant", content: responseNotice ? `${responseNotice}\n\n${finalAnswer}` : finalAnswer, question: text }
      ]);

      speakText(finalAnswer);
    } catch (err) {
      const message = err instanceof Error ? err.message : "Unknown error";
      setError(message);

      if (streamPlaceholderAdded) {
        setMessages(previous => previous.at(-1)?.role === "assistant" && !previous.at(-1)?.content
          ? previous.slice(0, -1)
          : previous);
      } else {
        setMessages(previous => [
          ...previous,
          { role: "assistant", content: "I could not get an AI response. Please check the backend chat API and selected AI provider." }
        ]);
      }
    } finally {
      setLoading(false);
      setLoadingStage("");
    }
  }

  async function addImages(files: FileList | null) {
    if (!files?.length) return;
    const allowed = ["image/png", "image/jpeg", "image/webp"];
    const selected = Array.from(files);
    if (imageAttachments.length + selected.length > 4) {
      setError("Attach up to 4 screenshots to one question.");
      return;
    }
    const loaded: ImageAttachment[] = [];
    let totalSize = imageAttachments.reduce((total, image) => total + image.size, 0);
    for (const file of selected) {
      if (!allowed.includes(file.type)) {
        setError("Use PNG, JPEG, or WebP screenshots.");
        return;
      }
      if (file.size > 5 * 1024 * 1024) {
        setError(`${file.name} is over 5 MB. Choose a smaller screenshot.`);
        return;
      }
      const prepared = await prepareScreenshot(file);
      if (prepared.size > 5 * 1024 * 1024) {
        setError(`${file.name} is still over 5 MB after resizing. Choose a smaller screenshot.`);
        return;
      }
      totalSize += prepared.size;
      if (totalSize > 16 * 1024 * 1024) {
        setError("Screenshots must total 16 MB or less per message after resizing.");
        return;
      }
      loaded.push(prepared);
    }
    setImageAttachments(previous => [...previous, ...loaded]);
    setError("");
  }

  async function startVoiceChat() {
    if (listening) {
      if (recorderRef.current?.state === "recording") recorderRef.current.stop();
      return;
    }

    if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === "undefined") {
      setError("Audio recording is not available in this browser. Use a current browser over HTTPS or localhost.");
      return;
    }

    if (!responseLanguage) {
      setError("Choose a language or enter a valid BCP 47 locale, such as hi-IN or fr-CA.");
      return;
    }

    stopSpeaking();
    setError("");

    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      audioStreamRef.current = stream;

      const mimeType = ["audio/webm;codecs=opus", "audio/mp4", "audio/webm"]
        .find(type => MediaRecorder.isTypeSupported(type));
      const recorder = new MediaRecorder(stream, mimeType ? { mimeType } : undefined);
      recorderRef.current = recorder;
      audioChunksRef.current = [];

      recorder.ondataavailable = event => {
        if (event.data.size > 0) audioChunksRef.current.push(event.data);
      };

      recorder.onerror = () => {
        setError("Audio recording failed. Check microphone permission and try again.");
        setListening(false);
        stream.getTracks().forEach(track => track.stop());
      };

      recorder.onstop = async () => {
        setListening(false);
        stream.getTracks().forEach(track => track.stop());
        audioStreamRef.current = null;

        const audio = new Blob(audioChunksRef.current, {
          type: recorder.mimeType || "audio/webm",
        });
        audioChunksRef.current = [];

        if (audio.size === 0) {
          setError("No audio was recorded. Try again and speak after recording starts.");
          return;
        }
        if (audio.size > 25 * 1024 * 1024) {
          setError("This recording is over 25 MB. Record a shorter voice message.");
          return;
        }

        setLoading(true);
        setLoadingStage("Converting and transcribing speech with Whisper...");
        setError("");
        try {
          let transcriptionAudio: Blob;
          try {
            transcriptionAudio = await convertRecordingToWav(audio);
          } catch {
            throw new Error("Could not convert the microphone recording. Try the latest Chrome or Edge browser.");
          }
          if (transcriptionAudio.size > 25 * 1024 * 1024) {
            throw new Error("Converted recording is over 25 MB. Record a shorter voice message.");
          }
          const formData = new FormData();
          formData.append("file", transcriptionAudio, "voice.wav");
          formData.append("provider", "whisper");
          formData.append("language", activeLocale);

          const response = await fetch("/api/transcribe", {
            method: "POST",
            body: formData,
          });
          const data = await response.json().catch(() => ({})) as {
            text?: string;
            detail?: string;
            fallback_notice?: string;
          };

          if (!response.ok) {
            throw new Error(data.detail || `Transcription failed (HTTP ${response.status}).`);
          }

          const transcript = data.text?.trim();
          if (!transcript) throw new Error("No speech was detected. Please try again.");
          setLoadingStage("Sending your transcript to TechOps AI...");
          await sendMessage(transcript, data.fallback_notice);
        } catch (err) {
          setError(err instanceof Error ? err.message : "Voice transcription failed.");
        } finally {
          setLoading(false);
          setLoadingStage("");
        }
      };

      recorder.start();
      setListening(true);
    } catch (err) {
      audioStreamRef.current?.getTracks().forEach(track => track.stop());
      audioStreamRef.current = null;
      const name = err instanceof DOMException ? err.name : "";
      setError(
        name === "NotAllowedError" || name === "PermissionDeniedError"
          ? "Microphone access was denied. Allow microphone access for this site in your browser settings, then try again."
          : "Could not access the microphone. Check that it is connected and not being used by another app.",
      );
    }
  }

  function clearChat() {
    stopSpeaking();
    setMessages([
      {
        role: "assistant",
        content: "New conversation started. How can I help you?"
      }
    ]);
    setError("");
    setQuestion("");
    setImageAttachments([]);
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">T</div>
          <div>
            <h2>TechOps AI</h2>
            <span>Engineering Assistant</span>
          </div>
        </div>

        <div className="side-label">{ui.workspace}</div>
        <nav className="workspace-nav" aria-label="Workspace sections">
          {WORKSPACE_SECTIONS.map(section => (
            <button
              type="button"
              key={section.id}
              className={`nav-item ${activeSection === section.id ? "active" : ""}`}
              aria-label={section.label}
              title={section.label}
              onClick={() => setActiveSection(section.id)}
              aria-current={activeSection === section.id ? "page" : undefined}
            >
              <span className="nav-icon" aria-hidden="true">{({ assistant: "AI", azure: "AZ", infrastructure: "VM", networking: "NW", cost: "$", storage: "ST", logs: "LG", security: "SC", backup: "BK", iam: "ID", knowledge: "KB", reports: "RP" } as Record<WorkspaceSection, string>)[section.id]}</span>
              <span>{getSectionLabel(section.id, section.label, speechLocale === "custom" ? customLocale : speechLocale)}</span>
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <span className="status-dot"></span>
          <span>Local workspace</span>
          <small>v1.1</small>
        </div>
      </aside>

      <main className="main-panel">
        <header className="topbar">
          <div>
            <div className="eyebrow">UNIVERSAL AI PLATFORM</div>
            <h1>{activeSection === "assistant" ? "AI Engineering Assistant" : activeSectionLabel}</h1>
          </div>

          <div className="connection">
            <span className={apiStatus === "Connected" ? "status-dot" : "status-dot offline"}></span>
            API: {apiStatus}
            <button className="refresh-button" onClick={checkHealth}>Refresh</button>
          </div>
        </header>

        <section className="workspace">
          {activeSection === "assistant" ? (
            <>
          <div className="welcome">
            <div className="welcome-symbol">{String.fromCharCode(0x2726)}</div>
            <h2>{ui.welcome}</h2>
            <p>{ui.tagline}</p>
          </div>

          <div className="chat-toolbar">
            <span>{ui.conversation}</span>
            <button className="secondary-button" onClick={clearChat}>{ui.newChat}</button>
          </div>

          <div className="chat-window">
            {messages.map((message, index) => (
              <div className={`message-row ${message.role}`} key={index}>
                <div className="avatar">
                  {message.role === "user" ? "U" : "T"}
                </div>
                <div className="message-content">
                  <strong>{message.role === "user" ? "You" : "TechOps AI"}</strong>
                  <div className="message-markdown">{index === 0 && message.role === "assistant" && !message.question ? renderMarkdown(ui.greeting) : renderMarkdown(message.content)}</div>
                  {message.images?.length ? (
                    <div className="message-images">
                      {message.images.map((image, imageIndex) => (
                        <img key={imageIndex} src={image} alt={`Attached screenshot ${imageIndex + 1}`} />
                      ))}
                    </div>
                  ) : null}
                  {message.role === "assistant" && index > 0 && (
                    <button
                      className="speak-button"
                      onClick={() => speakText(message.content)}
                    >
                      {ui.readAloud}
                    </button>
                  )}
                  {message.role === "assistant" && index > 0 && message.content && <button className="speak-button" onClick={() => saveChatResponseAsReport(message, index)}>{ui.save}</button>}
                </div>
              </div>
            ))}

            {loading && loadingStage !== "Writing your answer..." && (
              <div className="message-row assistant">
                <div className="avatar">T</div>
                <div className="message-content">
                  <strong>TechOps AI</strong>
                  <p className="thinking">{loadingStage || "Generating your answer..."}</p>
                </div>
              </div>
            )}
            <div ref={messagesEndRef} />
          </div>

          {error && <div className="error-message">{error}</div>}

          <div className="composer">
            <div className="controls">
              <label>
                {ui.provider}
                <select value={provider} onChange={e => setProvider(e.target.value)}>
                  <option value="ollama">Ollama (Local)</option>
                  <option value="openai">OpenAI</option>
                </select>
              </label>

              <label>
                {ui.language}
                <select
                  value={speechLocale}
                  onChange={e => setSpeechLocale(e.target.value)}
                >
                  {LANGUAGE_LOCALES.map(locale => (
                    <option key={locale} value={locale}>
                      {getLanguageName(locale) ?? locale} ({locale})
                    </option>
                  ))}
                  <option value="custom">Other language or region...</option>
                </select>
              </label>

              {speechLocale === "custom" && (
                <label>
                  BCP 47 locale
                  <input
                    value={customLocale}
                    onChange={e => setCustomLocale(e.target.value)}
                    placeholder="e.g. hi-IN, fr-CA"
                    autoComplete="off"
                  />
                </label>
              )}

              <label className="voice-toggle">
                <input
                  type="checkbox"
                  checked={voiceEnabled}
                  onChange={e => setVoiceEnabled(e.target.checked)}
                />
                {ui.voice}
              </label>
            </div>

            <div className="input-row">
              <textarea
                value={question}
                onChange={e => setQuestion(e.target.value)}
                onKeyDown={e => {
                  if (e.key === "Enter" && !e.shiftKey) {
                    e.preventDefault();
                    sendMessage();
                  }
                }}
                placeholder={ui.placeholder}
                rows={2}
              />

              <input
                ref={imageInputRef}
                className="hidden-image-input"
                type="file"
                accept="image/png,image/jpeg,image/webp"
                multiple
                onChange={event => {
                  void addImages(event.target.files).catch(err => setError(err instanceof Error ? err.message : "Could not read screenshot."));
                  event.target.value = "";
                }}
              />

              <button
                className="attach-button"
                onClick={() => imageInputRef.current?.click()}
                disabled={loading}
                title="Attach screenshots"
                type="button"
              >
                {ui.image}
              </button>

              <button
                className={listening ? "mic-button recording" : "mic-button"}
                onClick={startVoiceChat}
                title="Start or stop voice input"
              >
                {listening ? "■ Stop" : `🎙 ${ui.mic}`}
              </button>

              <button
                onClick={() => sendMessage()}
                disabled={loading || (!question.trim() && imageAttachments.length === 0)}
              >
                {loading ? "..." : `${ui.send} ➤`}
              </button>
            </div>

            {imageAttachments.length > 0 && (
              <div className="attachment-preview">
                {imageAttachments.map((image, index) => (
                  <div className="attachment-item" key={`${image.name}-${index}`}>
                    <img src={image.dataUrl} alt={image.name} />
                    <span title={image.name}>{image.name}</span>
                    <button type="button" aria-label={`Remove ${image.name}`} onClick={() => setImageAttachments(previous => previous.filter((_, itemIndex) => itemIndex !== index))}>Ã—</button>
                  </div>
                ))}
              </div>
            )}

            <div className="composer-footer">
              {listening
                ? `Listening in ${responseLanguage ?? activeLocale}... Speak now.`
                : "Voice transcription uses local open-source Whisper (no API charge). Enter to send Â· Shift + Enter for a new line."}
              {speaking && (
                <button className="stop-button" onClick={stopSpeaking}>Stop voice</button>
              )}
            </div>
          </div>
            </>
          ) : renderSectionPage()}
        </section>
      </main>
    </div>
  );
}

export default App;
