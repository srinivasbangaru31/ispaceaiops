import { useEffect, useState } from "react";
import "./index.css";

type Message = {
  role: "user" | "assistant";
  content: string;
};

type Provider = "ollama" | "openai";
type Language = "English" | "Telugu";
type ChatResponse = {
  answer?: string;
  detail?: string;
};

function App() {
  const [provider, setProvider] = useState<Provider>("ollama");
  const [language, setLanguage] = useState<Language>("English");
  const [question, setQuestion] = useState("");
  const [messages, setMessages] = useState<Message[]>([
    {
      role: "assistant",
      content:
        "Hello! I am TechOps AI. Ask a general question or ask about Azure, IT infrastructure, security, networking, Windows, or Linux.",
    },
  ]);
  const [loading, setLoading] = useState(false);
  const [apiStatus, setApiStatus] = useState("Checking...");
  const [error, setError] = useState("");

  useEffect(() => {
    const controller = new AbortController();

    fetch("/health", { signal: controller.signal })
      .then((response) => {
        setApiStatus(response.ok ? "Connected" : "API unavailable");
      })
      .catch(() => {
        if (!controller.signal.aborted) setApiStatus("Backend offline");
      });

    return () => controller.abort();
  }, []);

  async function sendMessage() {
    const text = question.trim();
    if (!text || loading) return;

    setMessages((previous) => [...previous, { role: "user", content: text }]);
    setQuestion("");
    setLoading(true);
    setError("");

    try {
      const response = await fetch("/api/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ question: text, provider, language }),
      });
      const data = (await response.json().catch(() => ({}))) as ChatResponse;

      if (!response.ok) {
        throw new Error(data.detail || `API error: ${response.status}`);
      }

      setMessages((previous) => [
        ...previous,
        { role: "assistant", content: data.answer ?? "The API returned no answer." },
      ]);
    } catch (err) {
      const message = err instanceof Error ? err.message : "Unknown error";
      setError(message);
      setMessages((previous) => [
        ...previous,
        {
          role: "assistant",
          content:
            "I could not get a response. Check that the backend and selected AI provider are available.",
        },
      ]);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="app-shell">
      <aside className="sidebar" aria-label="Workspace navigation">
        <div className="brand">
          <div className="brand-icon" aria-hidden="true">T</div>
          <div>
            <h2>TechOps AI</h2>
            <span>Engineering Assistant</span>
          </div>
        </div>

        <p className="side-label">WORKSPACE</p>
        <div className="nav-item active" aria-current="page">✦ &nbsp; AI Assistant</div>
        <div className="nav-item">☁ &nbsp; Azure Operations</div>
        <div className="nav-item">⌘ &nbsp; Infrastructure</div>
        <div className="nav-item">⌁ &nbsp; Networking</div>
        <div className="nav-item">▤ &nbsp; Knowledge Base</div>
        <div className="nav-item">◷ &nbsp; Reports</div>

        <div className="sidebar-bottom">
          <span className="status-dot" aria-hidden="true" />
          <span>Local workspace</span>
          <small>v1.0</small>
        </div>
      </aside>

      <main className="main-panel">
        <header className="topbar">
          <div>
            <p className="eyebrow">UNIVERSAL AI PLATFORM</p>
            <h1>AI Engineering Assistant</h1>
          </div>
          <div className="connection" role="status" aria-live="polite">
            <span
              className={`status-dot${apiStatus === "Connected" ? "" : " offline"}`}
              aria-hidden="true"
            />
            API: {apiStatus}
          </div>
        </header>

        <section className="workspace" aria-label="AI assistant chat">
          <div className="welcome">
            <div className="welcome-symbol" aria-hidden="true">✦</div>
            <h2>Your AI operations workspace</h2>
            <p>Ask questions, troubleshoot technical issues, and get engineering assistance.</p>
          </div>

          <div className="chat-window" aria-live="polite" aria-busy={loading}>
            {messages.map((message, index) => (
              <div className={`message-row ${message.role}`} key={`${message.role}-${index}`}>
                <div className="avatar" aria-hidden="true">
                  {message.role === "user" ? "U" : "T"}
                </div>
                <div className="message-content">
                  <strong>{message.role === "user" ? "You" : "TechOps AI"}</strong>
                  <p>{message.content}</p>
                </div>
              </div>
            ))}

            {loading && (
              <div className="message-row assistant">
                <div className="avatar" aria-hidden="true">T</div>
                <div className="message-content">
                  <strong>TechOps AI</strong>
                  <p className="thinking">Processing your request...</p>
                </div>
              </div>
            )}
          </div>

          {error && <div className="error-message" role="alert">API error: {error}</div>}

          <form
            className="composer"
            onSubmit={(event) => {
              event.preventDefault();
              void sendMessage();
            }}
          >
            <div className="controls">
              <label>
                AI Provider
                <select
                  value={provider}
                  onChange={(event) => setProvider(event.target.value as Provider)}
                >
                  <option value="ollama">Ollama (Local)</option>
                  <option value="openai">OpenAI</option>
                </select>
              </label>

              <label>
                Response Language
                <select
                  value={language}
                  onChange={(event) => setLanguage(event.target.value as Language)}
                >
                  <option value="English">English</option>
                  <option value="Telugu">Telugu</option>
                </select>
              </label>
            </div>

            <div className="input-row">
              <label className="visually-hidden" htmlFor="question">Your question</label>
              <textarea
                id="question"
                value={question}
                onChange={(event) => setQuestion(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === "Enter" && !event.shiftKey) {
                    event.preventDefault();
                    void sendMessage();
                  }
                }}
                placeholder="Ask TechOps AI anything..."
                rows={2}
              />
              <button type="submit" disabled={loading || !question.trim()}>
                {loading ? "Sending..." : "Send"}
              </button>
            </div>
            <p className="composer-footer">
              Enter to send · Shift + Enter for a new line · Verify important technical actions before execution.
            </p>
          </form>
        </section>
      </main>
    </div>
  );
}

export default App;
