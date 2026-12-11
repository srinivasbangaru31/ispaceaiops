import logging
import os
import sys
import wave
import asyncio
import json
import base64
import binascii
from array import array
from io import BytesIO
from pathlib import Path

import httpx
from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from fastapi.responses import StreamingResponse
from openai import (
    APIConnectionError,
    APIStatusError,
    AsyncOpenAI,
    AuthenticationError,
    BadRequestError,
    OpenAIError,
    PermissionDeniedError,
    RateLimitError,
)
from pydantic import BaseModel, Field

from backend.orchestrator.supervisor import process_question, stream_question
from backend.providers.ai_provider import OLLAMA_URL, OLLAMA_VISION_MODEL
from backend.providers.whisper_provider import transcribe_wav

router = APIRouter()
logger = logging.getLogger(__name__)
MAX_AUDIO_BYTES = 25 * 1024 * 1024
MAX_CHAT_IMAGES = 4
MAX_CHAT_IMAGE_BYTES = 5 * 1024 * 1024
MAX_CHAT_IMAGE_TOTAL_BYTES = 16 * 1024 * 1024
OLLAMA_TRANSCRIPTION_MODEL = os.getenv("OLLAMA_TRANSCRIPTION_MODEL", "lfm3-audio")
AUDIO_EXTENSIONS = {".flac", ".mp3", ".mp4", ".mpeg", ".mpga", ".m4a", ".ogg", ".wav", ".webm"}
MIME_EXTENSIONS = {
    "audio/flac": ".flac",
    "audio/mpeg": ".mp3",
    "audio/mp4": ".mp4",
    "audio/ogg": ".ogg",
    "audio/wav": ".wav",
    "audio/x-wav": ".wav",
    "audio/webm": ".webm",
}


class ChatRequest(BaseModel):
    question: str = Field(min_length=1, max_length=10000)
    provider: str = "ollama"
    language: str = Field(default="English", min_length=1, max_length=100)
    images: list[str] = Field(default_factory=list, max_length=MAX_CHAT_IMAGES)


def _validate_chat_images(images: list[str]) -> list[str]:
    decoded_total = 0
    validated = []
    for image in images:
        header, separator, encoded = image.partition(",")
        if not separator or header not in {
            "data:image/png;base64", "data:image/jpeg;base64", "data:image/webp;base64"
        }:
            raise HTTPException(status_code=415, detail="Screenshots must be PNG, JPEG, or WebP images.")
        try:
            raw = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HTTPException(status_code=400, detail="An uploaded screenshot is not valid base64 image data.") from exc
        if not raw or len(raw) > MAX_CHAT_IMAGE_BYTES:
            raise HTTPException(status_code=413, detail="Each screenshot must be 5 MB or smaller.")
        signatures = {
            "data:image/png;base64": raw.startswith(b"\x89PNG\r\n\x1a\n"),
            "data:image/jpeg;base64": raw.startswith(b"\xff\xd8\xff"),
            "data:image/webp;base64": raw.startswith(b"RIFF") and raw[8:12] == b"WEBP",
        }
        if not signatures[header]:
            raise HTTPException(status_code=415, detail="The screenshot contents do not match the declared image type.")
        decoded_total += len(raw)
        if decoded_total > MAX_CHAT_IMAGE_TOTAL_BYTES:
            raise HTTPException(status_code=413, detail="Screenshots must total 16 MB or less per message.")
        validated.append(image)
    return validated


async def _transcribe_with_ollama(filename: str, audio_bytes: bytes, content_type: str, language: str):
    language_code = language.strip().split("-", 1)[0]
    data = {"model": OLLAMA_TRANSCRIPTION_MODEL}
    if len(language_code) == 2 and language_code.isalpha():
        data["language"] = language_code

    async with httpx.AsyncClient(timeout=180) as client:
        response = await client.post(
            f"{OLLAMA_URL.rstrip('/')}/v1/audio/transcriptions",
            data=data,
            files={"file": (filename, audio_bytes, content_type)},
        )
        response.raise_for_status()
        result = response.json()
        return result.get("text", "").strip()


def _contains_speech_energy(audio_bytes: bytes) -> bool:
    """Reject silence so audio models cannot invent a transcript for it."""
    try:
        with wave.open(BytesIO(audio_bytes), "rb") as audio:
            if (
                audio.getsampwidth() != 2
                or audio.getframerate() != 16000
                or audio.getnchannels() != 1
            ):
                raise HTTPException(
                    status_code=415,
                    detail="Local transcription requires mono 16-bit 16 kHz PCM WAV audio. Record again in a current browser.",
                )
            samples = array("h")
            samples.frombytes(audio.readframes(audio.getnframes()))
            if sys.byteorder != "little":
                samples.byteswap()
    except wave.Error as exc:
        raise HTTPException(
            status_code=415,
            detail="Local transcription requires WAV audio. Record again in a current browser.",
        ) from exc

    if not samples:
        return False
    # Sample every eighth value to keep the check quick for long recordings.
    sampled = samples[::8]
    rms = (sum(sample * sample for sample in sampled) / len(sampled)) ** 0.5
    return rms >= 120


@router.post("/transcribe")
async def transcribe_audio(
    file: UploadFile = File(...),
    provider: str = Form(default="ollama"),
    language: str = Form(default="en-US"),
):
    provider = provider.strip().lower()
    if provider not in {"openai", "ollama", "whisper"}:
        raise HTTPException(status_code=400, detail="Unsupported AI provider.")
    content_type = (file.content_type or "audio/webm").split(";", 1)[0].strip().lower()
    filename = Path(file.filename or "voice.webm").name
    extension = Path(filename).suffix.lower()
    if extension not in AUDIO_EXTENSIONS:
        extension = MIME_EXTENSIONS.get(content_type, ".webm")
        filename = f"voice{extension}"

    if not content_type.startswith("audio/") and content_type != "application/octet-stream":
        raise HTTPException(status_code=415, detail="Upload an audio recording to transcribe.")

    try:
        audio_bytes = await file.read(MAX_AUDIO_BYTES + 1)
        if not audio_bytes:
            raise HTTPException(status_code=400, detail="The audio recording is empty.")
        if len(audio_bytes) > MAX_AUDIO_BYTES:
            raise HTTPException(status_code=413, detail="Audio recordings must be 25 MB or smaller.")

        if provider == "whisper":
            if not _contains_speech_energy(audio_bytes):
                raise HTTPException(
                    status_code=422,
                    detail="No speech was detected. Check the selected microphone and speak after recording starts.",
                )
            try:
                text = await asyncio.to_thread(transcribe_wav, audio_bytes, language)
            except Exception as exc:
                logger.exception("Local Whisper transcription failed")
                raise HTTPException(
                    status_code=503,
                    detail="Local Whisper could not transcribe this recording. Check backend logs and verify that the Whisper model is installed.",
                ) from exc
            if not text:
                raise HTTPException(status_code=422, detail="No speech was detected. Please try again.")
            return {"text": text, "provider": "whisper"}

        if provider == "ollama":
            if not _contains_speech_energy(audio_bytes):
                raise HTTPException(
                    status_code=422,
                    detail="No speech was detected. Check the selected microphone and speak after recording starts.",
                )
            try:
                text = await _transcribe_with_ollama(filename, audio_bytes, content_type, language)
            except httpx.ConnectError as exc:
                raise HTTPException(
                    status_code=503,
                    detail="Cannot reach local Ollama. Start Ollama and ensure OLLAMA_BASE_URL is correct.",
                ) from exc
            except httpx.HTTPStatusError as exc:
                logger.exception("Local Ollama transcription failed")
                if exc.response.status_code == 404:
                    detail = f"Ollama transcription model '{OLLAMA_TRANSCRIPTION_MODEL}' is not installed. Run: ollama pull {OLLAMA_TRANSCRIPTION_MODEL}"
                else:
                    detail = "Ollama could not transcribe this audio. Check that the selected model supports speech input."
                raise HTTPException(status_code=502, detail=detail) from exc
            except httpx.HTTPError as exc:
                logger.exception("Local Ollama transcription request failed")
                raise HTTPException(status_code=503, detail="Local Ollama transcription request failed.") from exc
            if not text:
                raise HTTPException(status_code=422, detail="No speech was detected. Please try again.")
            return {"text": text, "provider": "ollama"}

        api_key = os.getenv("OPENAI_API_KEY")
        if not api_key:
            try:
                if not _contains_speech_energy(audio_bytes):
                    raise HTTPException(
                        status_code=422,
                        detail="No speech was detected. Check the selected microphone and speak after recording starts.",
                    )
                text = await _transcribe_with_ollama(filename, audio_bytes, content_type, language)
                if text:
                    return {
                        "text": text,
                        "provider": "ollama",
                        "fallback_notice": "OpenAI is not configured; this voice message was transcribed locally with Ollama.",
                    }
            except httpx.HTTPError:
                logger.exception("Local transcription fallback failed")
            raise HTTPException(
                status_code=503,
                detail="OpenAI is not configured and local transcription failed. Check the Ollama service and model.",
            )

        try:
            async with AsyncOpenAI(api_key=api_key) as client:
                transcription = await client.audio.transcriptions.create(
                    model=os.getenv("OPENAI_TRANSCRIPTION_MODEL", "gpt-transcribe"),
                    file=(filename, audio_bytes, content_type),
                )
            return {"text": transcription.text, "provider": "openai"}
        except (
            RateLimitError,
            AuthenticationError,
            PermissionDeniedError,
            APIConnectionError,
            APIStatusError,
        ) as exc:
            logger.warning("OpenAI transcription unavailable; trying local Ollama fallback", exc_info=True)
            try:
                if not _contains_speech_energy(audio_bytes):
                    raise HTTPException(
                        status_code=422,
                        detail="No speech was detected. Check the selected microphone and speak after recording starts.",
                    )
                text = await _transcribe_with_ollama(filename, audio_bytes, content_type, language)
                if text:
                    return {
                        "text": text,
                        "provider": "ollama",
                        "fallback_notice": "OpenAI transcription is unavailable (quota, access, or network); this voice message was transcribed locally with Ollama.",
                    }
            except httpx.HTTPError:
                logger.exception("Local transcription fallback failed")
            if isinstance(exc, RateLimitError):
                raise HTTPException(
                    status_code=429,
                    detail="OpenAI transcription quota or rate limit reached and local transcription failed. Check API billing or Ollama availability.",
                ) from exc
            raise
    except HTTPException:
        raise
    except AuthenticationError:
        logger.exception("OpenAI rejected the configured transcription API key")
        raise HTTPException(
            status_code=502,
            detail="OpenAI rejected OPENAI_API_KEY. Check that the backend .env contains a valid API key."
        )
    except PermissionDeniedError:
        logger.exception("OpenAI denied access to the transcription model")
        raise HTTPException(
            status_code=502,
            detail="This OpenAI project cannot access the transcription model. Check project model permissions."
        )
    except RateLimitError:
        logger.exception("OpenAI transcription quota or rate limit reached")
        raise HTTPException(
            status_code=429,
            detail="OpenAI transcription quota or rate limit reached. Check API billing and usage limits."
        )
    except APIConnectionError:
        logger.exception("Could not connect to the OpenAI transcription API")
        raise HTTPException(
            status_code=503,
            detail="The backend cannot reach OpenAI. Check the server's internet connection, proxy, or firewall."
        )
    except BadRequestError:
        logger.exception("OpenAI rejected the transcription request")
        raise HTTPException(
            status_code=422,
            detail="OpenAI rejected the audio or transcription model. Check the audio format and OPENAI_TRANSCRIPTION_MODEL."
        )
    except APIStatusError:
        logger.exception("OpenAI transcription API returned an error status")
        raise HTTPException(
            status_code=502,
            detail="OpenAI's transcription service returned an error. Check the backend terminal for the request ID and status."
        )
    except OpenAIError:
        logger.exception("OpenAI transcription request failed")
        raise HTTPException(
            status_code=502,
            detail="OpenAI transcription failed. Check the backend terminal for details."
        )
    except Exception:
        logger.exception("Voice transcription failed")
        raise HTTPException(
            status_code=502,
            detail="Voice transcription failed unexpectedly. Check the backend terminal for details."
        )
    finally:
        await file.close()


@router.post("/chat")
async def chat(request: ChatRequest):

    provider = request.provider.lower()

    if provider not in ["openai", "ollama"]:
        raise HTTPException(
            status_code=400,
            detail="Unsupported AI provider."
        )

    language = request.language.strip()
    if not language or any(ord(char) < 32 for char in language):
        raise HTTPException(
            status_code=400,
            detail="Language must be a valid, non-empty language name or locale."
        )

    try:
        image_data = _validate_chat_images(request.images)
        result = await process_question(
            question=request.question,
            provider=provider,
            language=language,
            images=image_data,
        )

        return {
            "question": request.question,
            **result
        }

    except HTTPException:
        raise
    except httpx.HTTPStatusError as exc:
        if request.images and exc.response.status_code == 404:
            raise HTTPException(
                status_code=503,
                detail=f"Local screenshot model '{OLLAMA_VISION_MODEL}' is not installed. Run: ollama pull {OLLAMA_VISION_MODEL}",
            ) from exc
        logger.exception("Chat provider returned an HTTP error")
        raise HTTPException(status_code=502, detail="The selected AI provider returned an error. Check the backend logs.") from exc
    except httpx.HTTPError as exc:
        logger.exception("Chat provider could not be reached")
        raise HTTPException(status_code=503, detail="Could not reach the selected AI provider. Check that Ollama is running.") from exc
    except Exception:
        logger.exception("Chat request processing failed")
        raise HTTPException(
            status_code=502,
            detail="AI provider request failed. Check provider configuration."
        )


@router.post("/chat/stream")
async def chat_stream(request: ChatRequest):
    if request.provider.strip().lower() != "ollama":
        raise HTTPException(status_code=400, detail="Streaming is currently enabled for Ollama local chat.")

    language = request.language.strip()
    if not language or any(ord(char) < 32 for char in language):
        raise HTTPException(status_code=400, detail="Language must be a valid, non-empty language name or locale.")
    image_data = _validate_chat_images(request.images)

    async def events():
        yield f"data: {json.dumps({'type': 'start'})}\n\n"
        try:
            async for token in stream_question(request.question, language, image_data):
                yield f"data: {json.dumps({'type': 'token', 'text': token}, ensure_ascii=False)}\n\n"
            yield f"data: {json.dumps({'type': 'done'})}\n\n"
        except httpx.HTTPStatusError as exc:
            logger.exception("Streaming local chat request returned an HTTP error")
            if image_data and exc.response.status_code == 404:
                detail = f"Local screenshot model '{OLLAMA_VISION_MODEL}' is not installed. Run: ollama pull {OLLAMA_VISION_MODEL}"
            else:
                detail = "Local AI response failed. Check that Ollama is running and the selected model is installed."
            yield f"data: {json.dumps({'type': 'error', 'detail': detail})}\n\n"
        except Exception:
            logger.exception("Streaming local chat request failed")
            yield f"data: {json.dumps({'type': 'error', 'detail': 'Local AI response failed. Check that Ollama is running.'})}\n\n"

    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
