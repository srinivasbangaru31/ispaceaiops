import os
import json
import logging
import httpx
from dotenv import load_dotenv
from openai import AsyncOpenAI

load_dotenv()
logger = logging.getLogger(__name__)

OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
OLLAMA_URL = os.getenv(
    "OLLAMA_BASE_URL",
    "http://127.0.0.1:11434"
)
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2:3b")
OLLAMA_VISION_MODEL = os.getenv("OLLAMA_VISION_MODEL", "qwen2.5vl:3b")
OLLAMA_KEEP_ALIVE = os.getenv("OLLAMA_KEEP_ALIVE", "30m")
OLLAMA_MAX_TOKENS = int(os.getenv("OLLAMA_MAX_TOKENS", "256"))
OLLAMA_IMAGE_MAX_TOKENS = int(os.getenv("OLLAMA_IMAGE_MAX_TOKENS", "128"))
OLLAMA_PREWARM_VISION = os.getenv("OLLAMA_PREWARM_VISION", "true").strip().lower() not in {"0", "false", "no", "off"}


def _ollama_payload(question: str, language: str, stream: bool, images: list[str] | None = None):
    system_content = (
        f"Answer accurately and concisely in {language}. "
        "For technical investigations, distinguish verified facts from assumptions. "
        "Do not claim to have accessed live infrastructure unless a tool result confirms it."
    )
    if images:
        system_content += (
            " For screenshot questions, give the key observation, likely cause, and best next step "
            "in at most three short bullets and under 90 words."
        )
    return {
        "model": OLLAMA_VISION_MODEL if images else OLLAMA_MODEL,
        "stream": stream,
        "keep_alive": OLLAMA_KEEP_ALIVE,
        "messages": [
            {
                "role": "system",
                "content": system_content
            },
            {"role": "user", "content": question, **({"images": images} if images else {})}
        ],
        "options": {
            "num_predict": min(OLLAMA_MAX_TOKENS, OLLAMA_IMAGE_MAX_TOKENS) if images else OLLAMA_MAX_TOKENS,
            "temperature": 0.2,
        },
    }


async def prewarm_ollama_vision():
    """Load the local screenshot model before the first user image arrives."""
    if not OLLAMA_PREWARM_VISION:
        return

    tiny_png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jJZcAAAAASUVORK5CYII="
    payload = {
        "model": OLLAMA_VISION_MODEL,
        "stream": False,
        "keep_alive": OLLAMA_KEEP_ALIVE,
        "messages": [{"role": "user", "content": "Reply with OK.", "images": [tiny_png]}],
        "options": {"num_predict": 1, "temperature": 0},
    }
    try:
        async with httpx.AsyncClient(timeout=300) as client:
            response = await client.post(f"{OLLAMA_URL.rstrip('/')}/api/chat", json=payload)
            response.raise_for_status()
        logger.info("Local screenshot model %s is warmed and ready", OLLAMA_VISION_MODEL)
    except httpx.HTTPError:
        logger.warning(
            "Could not prewarm local screenshot model %s; it will load when the first image is sent",
            OLLAMA_VISION_MODEL,
            exc_info=True,
        )

async def ask_openai(question: str, language: str, images: list[str] | None = None):
    api_key = os.getenv("OPENAI_API_KEY")

    if not api_key:
        raise ValueError("OpenAI API key is not configured.")

    async with AsyncOpenAI(api_key=api_key) as client:
        response = await client.chat.completions.create(
            model=OPENAI_MODEL,
            messages=[
                {
                    "role": "system",
                    "content": f"Answer clearly and accurately in {language}. "
                               "For technical investigations, distinguish "
                               "verified facts from assumptions."
                },
                {
                    "role": "user",
                    "content": (
                        [{"type": "text", "text": question}]
                        + [
                            {"type": "image_url", "image_url": {"url": image}}
                            for image in (images or [])
                        ]
                        if images else question
                    ),
                }
            ]
        )

    return response.choices[0].message.content


async def ask_ollama(question: str, language: str, images: list[str] | None = None):
    ollama_images = [image.partition(",")[2] if image.startswith("data:") else image for image in (images or [])]
    async with httpx.AsyncClient(timeout=300 if images else 120) as client:
        response = await client.post(
            f"{OLLAMA_URL}/api/chat",
            json=_ollama_payload(question, language, stream=False, images=ollama_images or None),
        )

        response.raise_for_status()
        result = response.json()

        return result["message"]["content"]


async def stream_ollama(question: str, language: str, images: list[str] | None = None):
    ollama_images = [image.partition(",")[2] if image.startswith("data:") else image for image in (images or [])]
    async with httpx.AsyncClient(timeout=300 if images else 180) as client:
        async with client.stream(
            "POST",
            f"{OLLAMA_URL}/api/chat",
            json=_ollama_payload(question, language, stream=True, images=ollama_images or None),
        ) as response:
            response.raise_for_status()
            async for line in response.aiter_lines():
                if not line:
                    continue
                chunk = json.loads(line)
                if chunk.get("error"):
                    raise RuntimeError(chunk["error"])
                text = chunk.get("message", {}).get("content")
                if text:
                    yield text


async def ask_ai(question: str, provider: str, language: str, images: list[str] | None = None):
    if provider == "openai":
        return await ask_openai(question, language, images)

    if provider == "ollama":
        return await ask_ollama(question, language, images)

    raise ValueError("Unsupported AI provider.")
